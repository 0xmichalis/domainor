use std::collections::BTreeSet;

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::header::{CONTENT_SECURITY_POLICY, HeaderMap};
use serde::{Deserialize, Deserializer, de::Error};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{MAX_PAGE_BODY, MAX_SCRIPTS, valid_digest};
use crate::config::dns_name;
use crate::input::Result;

// One 128-bit nonce, canonical padded Base64. Budget one field per script
// in the page inventory and one 8 KiB policy, the size of a bounded HTML tag.
const WIDTH: usize = 24;
const MAX_POLICY: usize = 8192;
const FIELD: &str = r#"\"nonce\":\""#;
const END: &str = r#"\""#;
const SOURCE: &str = "'nonce-";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    position: usize,
    offsets: Vec<usize>,
    script_sha256: String,
    policy_sha256: String,
}

// Only omission selects the default. Reject null and positional arrays.
pub fn approval<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Approval>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    if !value.is_object() {
        return Err(D::Error::custom("invalid_inline_nonce"));
    }
    serde_json::from_value(value)
        .map(Some)
        .map_err(D::Error::custom)
}

impl Approval {
    pub fn validate(&self, inline_count: usize) -> Result<()> {
        if !(1..=inline_count).contains(&self.position)
            || !valid_digest(&self.script_sha256)
            || !valid_digest(&self.policy_sha256)
            || !(1..=MAX_SCRIPTS).contains(&self.offsets.len())
        {
            return Err("invalid_inline_nonce");
        }
        // Each escaped field needs its opening delimiter and closing delimiter.
        let mut start = 0;
        for &offset in &self.offsets {
            if !(start + 1 + FIELD.len()..=MAX_PAGE_BODY - WIDTH - END.len() - 1).contains(&offset)
            {
                return Err("invalid_inline_nonce");
            }
            start = offset + WIDTH + END.len();
        }
        Ok(())
    }

    pub fn bind<'a>(&'a self, headers: &'a HeaderMap) -> Option<Binding<'a>> {
        let mut policies = headers.get_all(CONTENT_SECURITY_POLICY).iter();
        let header = policies.next()?;
        if policies.next().is_some() || header.as_bytes().len() > MAX_POLICY {
            return None;
        }
        let policy = header.to_str().ok()?;
        let value = script_nonce(policy)?;
        let offset = policy.substr_range(value)?.start;
        if masked_digest(policy, &[offset], value)? != self.policy_sha256 {
            return None;
        }
        Some(Binding {
            approval: self,
            value,
        })
    }
}

// Accept a single unambiguous script-src. Pin the rest of the policy byte
// for byte as well, so unrelated directive or source changes cannot pass.
fn script_nonce(policy: &str) -> Option<&str> {
    if policy.contains(',') {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut nonce = None;
    for directive in policy.split_terminator(';') {
        let mut parts = directive.split_ascii_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        if !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !names.insert(name)
            || name == "script-src-elem"
        {
            return None;
        }
        if name != "script-src" {
            // Reject other nonce sources, including mixed-case and malformed
            // ones. A nonce-like substring inside a URL is ordinary policy text.
            if parts.any(|token| {
                token
                    .get(..SOURCE.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(SOURCE))
            }) {
                return None;
            }
            continue;
        }
        for token in parts {
            if matches!(token, "'self'" | "'strict-dynamic'" | "'wasm-unsafe-eval'")
                || token
                    .strip_prefix("https://")
                    .is_some_and(|host| !host.ends_with('.') && dns_name(host, false).is_ok())
            {
                continue;
            }
            let value = token.strip_prefix(SOURCE)?.strip_suffix('\'')?;
            if nonce.is_some() || value.len() != WIDTH || STANDARD.decode(value).ok()?.len() != 16 {
                return None;
            }
            nonce = Some(value);
        }
    }
    nonce
}

pub struct Binding<'a> {
    approval: &'a Approval,
    pub value: &'a str,
}

impl Binding<'_> {
    pub fn position(&self) -> usize {
        self.approval.position
    }

    pub fn matches(&self, text: &str) -> bool {
        let offsets = &self.approval.offsets;
        let fields = text.match_indices(FIELD).map(|(i, _)| i + FIELD.len());
        fields.eq(offsets.iter().copied())
            && offsets.iter().all(|&offset| {
                text[..offset - FIELD.len()].ends_with(['{', ','])
                    && text
                        .get(offset + WIDTH..)
                        .and_then(|tail| tail.strip_prefix(END))
                        .is_some_and(|tail| tail.starts_with([',', '}']))
            })
            && masked_digest(text, offsets, self.value).as_ref()
                == Some(&self.approval.script_sha256)
    }
}

// Hash the original byte stream with fixed-width NULs only at verified
// offsets. NUL is neither a Base64 character nor valid parsed script text.
fn masked_digest(text: &str, offsets: &[usize], value: &str) -> Option<String> {
    let mut hash = Sha256::new();
    let mut start = 0;
    for &offset in offsets {
        hash.update(text.get(start..offset)?.as_bytes());
        text.get(offset..)?.strip_prefix(value)?;
        hash.update([0; WIDTH]);
        start = offset + WIDTH;
    }
    hash.update(text.get(start..)?.as_bytes());
    Some(hex::encode(hash.finalize()))
}

#[cfg(test)]
mod tests {
    use reqwest::header::{CONTENT_SECURITY_POLICY_REPORT_ONLY, HeaderValue};
    use serde_json::json;
    use tokio::time::Instant;

    use super::*;
    use crate::edge::{Manifest, PARSE_BUDGET, html, inspect_inventory, run, sha256};
    use crate::report::Target;
    use crate::test_http::{Fixture, Request};

    fn body(value: &str) -> String {
        format!(r#"load("é", "[{{\"nonce\":\"{value}\"}},{{\"nonce\":\"{value}\"}}]", "build-1")"#)
    }

    fn policy(value: &str) -> String {
        format!(
            "default-src 'self'; script-src 'self' https://nonce-assets.test 'nonce-{value}'; base-uri 'none'"
        )
    }

    fn rule() -> Value {
        let mask = "\0".repeat(24);
        json!({
            "position": 2, "offsets": [26, 67],
            "script_sha256": sha256(body(&mask).as_bytes()),
            "policy_sha256": sha256(policy(&mask).as_bytes())
        })
    }

    fn manifest(rule: Value, count: usize) -> Result<Manifest> {
        let data = json!({"pages": [{
            "url": "https://page.test/", "scripts": {},
            "inline_sha256": vec![sha256(b"init()"); count], "inline_nonce": rule
        }]});
        Manifest::parse(data.to_string().as_bytes())
    }

    fn headers(policy: &str) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(policy).map_err(|_| "test_header")?,
        );
        Ok(headers)
    }

    #[test]
    fn manifest_requires_bounded_distinct_slots_and_one_inline_approval() -> Result<()> {
        manifest(rule(), MAX_SCRIPTS - 1)?;
        assert_eq!(
            manifest(rule(), MAX_SCRIPTS).err(),
            Some("manifest_script_limit")
        );
        assert_eq!(manifest(Value::Null, 1).err(), Some("invalid_manifest"));
        let positional = json!([
            2,
            [26, 67],
            rule()["script_sha256"],
            rule()["policy_sha256"]
        ]);
        assert_eq!(manifest(positional, 1).err(), Some("invalid_manifest"));
        let mut entry = rule();
        entry["other"] = json!("sentinel");
        assert_eq!(manifest(entry, 1).err(), Some("invalid_manifest"));
        for (key, value) in [
            ("position", json!(0)),
            ("position", json!(3)),
            ("script_sha256", json!("sentinel")),
            ("policy_sha256", json!("A".repeat(64))),
            ("offsets", json!([])),
            ("offsets", json!([FIELD.len()])),
            ("offsets", json!([67, 26])),
            ("offsets", json!([26, 26])),
            ("offsets", json!([26, 49])),
            ("offsets", json!([usize::MAX])),
            ("offsets", json!([MAX_PAGE_BODY - WIDTH - END.len()])),
        ] {
            let mut entry = rule();
            entry[key] = value;
            assert_eq!(manifest(entry, 1).err(), Some("invalid_inline_nonce"));
        }
        let mut entry = rule();
        entry["offsets"] = json!([FIELD.len() + 1, MAX_PAGE_BODY - WIDTH - END.len() - 1]);
        manifest(entry, 1)?;
        let mut entry = rule();
        let offsets = (1..=MAX_SCRIPTS + 1).map(|i| i * 64).collect::<Vec<_>>();
        entry["offsets"] = json!(&offsets[..MAX_SCRIPTS]);
        manifest(entry.clone(), 1)?;
        entry["offsets"] = json!(offsets);
        assert_eq!(manifest(entry, 1).err(), Some("invalid_inline_nonce"));
        Ok(())
    }

    #[test]
    fn nonce_text_in_urls_stays_literal_in_the_approved_policy() -> Result<()> {
        let mut approval: Approval = serde_json::from_value(rule()).map_err(|_| "test_rule")?;
        // The URL contains the exact quoted source from the first rotation.
        let literal = STANDARD.encode([1; 16]);
        let path = format!("img-src https://assets.test/'nonce-{literal}'; script-src 'nonce-@'");
        for template in [
            "script-src https://files-assets.test 'nonce-@'",
            "script-src https://nonce-assets.test 'nonce-@'",
            "script-src 'nonce-@' https://nonce-assets.test",
            "img-src https://nonce-assets.test; script-src 'nonce-@'",
            &path,
        ] {
            approval.policy_sha256 = sha256(template.replace('@', &"\0".repeat(WIDTH)).as_bytes());
            for byte in [1, 2] {
                let policy = template.replace('@', &STANDARD.encode([byte; 16]));
                assert!(approval.bind(&headers(&policy)?).is_some());
                let changed = policy.replace("assets.test", "others.test");
                assert!(script_nonce(&changed).is_some());
                assert!(approval.bind(&headers(&changed)?).is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn empty_directives_are_skipped_but_their_bytes_stay_pinned() -> Result<()> {
        let value = STANDARD.encode([1; 16]);
        let policy = format!(";; script-src 'nonce-{value}'; ; base-uri 'none';;");
        let mut approval: Approval = serde_json::from_value(rule()).map_err(|_| "test_rule")?;
        approval.policy_sha256 = sha256(policy.replace(&value, &"\0".repeat(WIDTH)).as_bytes());
        assert!(approval.bind(&headers(&policy)?).is_some());

        let changed = policy.replace("; ;", ";;");
        assert_eq!(script_nonce(&changed), Some(value.as_str()));
        assert!(approval.bind(&headers(&changed)?).is_none());
        assert!(script_nonce(&format!("{policy} script-src 'self'")).is_none());
        assert!(script_nonce(";; ;").is_none());
        Ok(())
    }

    #[test]
    fn only_a_single_enforced_approved_script_policy_can_bind() -> Result<()> {
        let value = STANDARD.encode([0; 16]);
        let valid = policy(&value);
        let mut approval: Approval = serde_json::from_value(rule()).map_err(|_| "test_rule")?;
        let mut response = HeaderMap::new();
        assert!(approval.bind(&response).is_none());
        assert!(
            script_nonce(&format!(
                "script-src https://cdn.test 'strict-dynamic' 'nonce-{value}'"
            ))
            .is_some()
        );
        let header = HeaderValue::from_str(&valid).map_err(|_| "test_header")?;
        response.insert(CONTENT_SECURITY_POLICY_REPORT_ONLY, header.clone());
        assert!(approval.bind(&response).is_none());
        response.append(CONTENT_SECURITY_POLICY, header.clone());
        assert!(approval.bind(&response).is_some());
        response.append(CONTENT_SECURITY_POLICY, header);
        assert!(approval.bind(&response).is_none());
        assert!(
            approval
                .bind(&headers(&valid.replace("base-uri", "form-action"))?)
                .is_none()
        );

        for invalid in [
            "script-src 'self'".to_owned(),
            valid.replace("script-src", "style-src"),
            valid.replace("script-src", "script-src-elem"),
            format!("{valid}; script-src-elem 'self'"),
            format!("{valid}; SCRIPT-SRC-ELEM 'none'"),
            format!("{valid}; script-src 'self'"),
            format!("{valid}, default-src 'self'"),
            format!("{valid}; style-src 'nonce-{value}'"),
            format!("style-src 'NONCE-{value}'; {valid}"),
            format!("{valid}; img-src 'nonce-invalid'"),
            format!("{valid}; bogus@name x"),
            format!("script-src 'nonce-{value}' 'nonce-{value}'"),
            format!(
                "script-src 'nonce-{value}' 'nonce-{}'",
                STANDARD.encode([1; 16])
            ),
            format!("script-src 'nonce-{value}' 'NONCE-{value}'"),
            format!("script-src nonce-{value}"),
            format!("script-src 'nonce-{value}"),
            format!("script-src 'nonce-{value}'x"),
            format!("script-src 'nonce-{value}' 'none'"),
            format!("script-src 'nonce-{value}' https://broken..test"),
            format!("script-src 'nonce-{value}' not-a-source?"),
            policy(&value[..23]),
            policy(&format!("{value}=")),
            policy(&STANDARD.encode([0; 17])),
            policy(&value.replace("A==", "B==")),
            policy(&value.replace('A', "_")),
        ] {
            assert!(script_nonce(&invalid).is_none());
        }

        let limit = format!("{valid}{}", " ".repeat(MAX_POLICY - valid.len()));
        approval.policy_sha256 = sha256(limit.replace(&value, &"\0".repeat(WIDTH)).as_bytes());
        assert!(approval.bind(&headers(&limit)?).is_some());
        let over = format!("{limit} ");
        approval.policy_sha256 = sha256(over.replace(&value, &"\0".repeat(WIDTH)).as_bytes());
        assert!(approval.bind(&headers(&over)?).is_none());
        Ok(())
    }

    #[test]
    fn only_the_approved_script_and_exact_fields_can_match() -> Result<()> {
        let value = STANDARD.encode([0xfb; 16]);
        let other = STANDARD.encode([9; 16]);
        let response = headers(&policy(&value))?;
        let page = manifest(rule(), 1)?.pages.pop().ok_or("test_page")?;
        let approval = page.inline_nonce.as_ref().ok_or("test_rule")?;
        let inline = body(&value);
        let tag = format!(r#"<script nonce="{value}">{inline}</script>"#);
        let first = "<script>init()</script>";
        let scan = |text: &str| {
            let inventory = html::inventory(
                &format!("<!doctype html>{text}"),
                &page.url,
                Instant::now() + PARSE_BUDGET,
                false,
                approval.bind(&response),
            )?;
            let mut report = Target::new("page", None);
            inspect_inventory(&page, &inventory, &mut report);
            Ok::<_, &'static str>(
                report
                    .findings
                    .into_iter()
                    .map(|f| (f.code, f.count))
                    .collect::<Vec<_>>(),
            )
        };
        let approved = format!("{first}{tag}");
        assert!(scan(&approved)?.is_empty());
        assert_eq!(scan(first)?, [("inline_missing".to_owned(), 1)]);
        assert_eq!(
            scan(&format!("{approved}{tag}"))?,
            [("inline_added".to_owned(), 1)]
        );
        assert_eq!(
            scan(&format!("{approved}{first}"))?,
            [("inline_added".to_owned(), 1)]
        );
        let changed = [
            ("inline_added".to_owned(), 1),
            ("inline_missing".to_owned(), 1),
        ];
        for altered in [
            format!("{tag}{first}"),
            format!("{first}<svg>{tag}</svg>"),
            format!("{first}<template>{tag}</template>"),
            format!(
                "{approved}<meta http-equiv=Content-Security-Policy content=\"script-src 'self'\">"
            ),
            format!("{approved}<link nonce=\"{other}\">"),
            approved.replace(&format!(" nonce=\"{value}\""), ""),
            approved.replace(" nonce=", " type=module nonce="),
            approved.replacen(&value, &other, 1),
            approved.replace(&value, &other),
            approved.replace(&inline, &inline.replacen(&value, &other, 1)),
            approved.replace(&inline, &body(&other)),
            approved.replace("build-1", "build-2"),
            approved.replace("load(", "next("),
            approved.replace("é", "e"),
            approved.replace("nonce\\", "other\\"),
            approved.replace(&inline, &format!("{inline};")),
            approved.replace(&inline, &inline[..inline.len() - 1]),
            approved.replace(&inline, &inline[..40]),
            approved.replace("init()", "changed()"),
        ] {
            assert_eq!(scan(&altered)?, changed);
        }

        let handler = tag.replace("<script ", "<script onclick='init()' ");
        assert_eq!(scan(&handler)?, changed);
        Ok(())
    }

    #[test]
    fn matching_digests_cannot_authorize_other_slots_or_unlisted_fields() -> Result<()> {
        let value = STANDARD.encode([1; 16]);
        let response = headers(&policy(&value))?;
        let inline = body(&value);
        for (text, count) in [
            (inline.clone(), 1),
            (inline.replace("nonce", "other"), 2),
            (inline.replace('{', " "), 2),
            (inline.replace('}', " "), 2),
            (inline.replace(r#"\"}"#, r#"\\}"#), 2),
        ] {
            let mut entry = rule();
            entry["offsets"] = json!(&[26, 67][..count]);
            entry["script_sha256"] = json!(sha256(
                text.replacen(&value, &"\0".repeat(24), count).as_bytes()
            ));
            let approval: Approval = serde_json::from_value(entry).map_err(|_| "test_rule")?;
            assert!(
                !approval
                    .bind(&response)
                    .ok_or("test_binding")?
                    .matches(&text)
            );
        }
        Ok(())
    }

    #[test]
    fn full_field_budget_keeps_other_identical_bytes_literal() -> Result<()> {
        let value = STANDARD.encode([1; 16]);
        let other = STANDARD.encode([2; 16]);
        let response = headers(&policy(&value))?;
        let template = |field: &str, literal: &str| {
            let item = format!(r#"{{\"nonce\":\"{field}\"}},"#);
            format!(r#"run("[{}0]", "{literal}")"#, item.repeat(MAX_SCRIPTS))
        };
        let approved = template(&"\0".repeat(24), &value);
        let mut entry = rule();
        entry["offsets"] = json!(
            approved
                .match_indices(&"\0".repeat(24))
                .map(|(i, _)| i)
                .collect::<Vec<_>>()
        );
        entry["script_sha256"] = json!(sha256(approved.as_bytes()));
        let approval: Approval = serde_json::from_value(entry).map_err(|_| "test_rule")?;
        approval.validate(2)?;
        let bound = approval.bind(&response).ok_or("test_binding")?;
        assert!(bound.matches(&template(&value, &value)));
        assert!(!bound.matches(&template(&value, &other)));
        Ok(())
    }

    #[tokio::test]
    async fn rotation_is_opt_in_and_policy_failure_preserves_asset_checks() -> Result<()> {
        let fixture = Fixture::start(&["page.test"], |request| {
            if request.target == "/lib.js" {
                return Ok(Request::response("200 OK", "", b"library"));
            }
            let value = STANDARD.encode([if request.target == "/a" { 1 } else { 2 }; 16]);
            let header = if request.target == "/missing" {
                String::new()
            } else {
                format!("Content-Security-Policy: {}\r\n", policy(&value))
            };
            let text = format!(
                r#"<!doctype html><script src="/lib.js"></script><script>init()</script><script nonce="{value}">{}</script>"#,
                body(&value)
            );
            Ok(Request::response(
                "200 OK",
                &format!("Content-Type: text/html; charset=utf-8\r\n{header}"),
                text.as_bytes(),
            ))
        })
        .await?;
        fixture
            .run(async {
                let dir = tempfile::tempdir().map_err(|_| "test_directory")?;
                let path = dir.path().join("manifest.json");
                for opt_in in [false, true] {
                    let pages = ["a", "b", "missing"].map(|name| {
                        let asset = if name == "missing" { "old" } else { "library" };
                        let mut page = json!({
                            "url": format!("https://page.test/{name}"),
                            "scripts": {"https://page.test/lib.js": sha256(asset.as_bytes())},
                            "inline_sha256": [sha256(b"init()")],
                        });
                        if opt_in {
                            page["inline_nonce"] = rule();
                        } else {
                            page["inline_sha256"] = json!([
                                sha256(b"init()"),
                                sha256(body(&STANDARD.encode([1; 16])).as_bytes())
                            ]);
                        }
                        page
                    });
                    std::fs::write(&path, json!({"pages": pages}).to_string())
                        .map_err(|_| "test_manifest")?;
                    let reports = run(&fixture.client, &path, Instant::now() + PARSE_BUDGET).await;
                    assert_eq!(reports.len(), 3);
                    assert!(reports.iter().all(|r| r.coverage_errors.is_empty()));
                    let findings = |index: usize| {
                        reports[index]
                            .findings
                            .iter()
                            .map(|f| (f.code.as_str(), f.count))
                            .collect::<Vec<_>>()
                    };
                    assert!(findings(0).is_empty());
                    if opt_in {
                        assert!(findings(1).is_empty());
                    } else {
                        assert_eq!(findings(1), [("inline_added", 1), ("inline_missing", 1)]);
                    }
                    assert_eq!(
                        findings(2),
                        [
                            ("inline_added", 1),
                            ("inline_missing", 1),
                            ("external_digest_changed", 1)
                        ]
                    );
                    let output = serde_json::to_string(&reports).map_err(|_| "test_report")?;
                    for private in [
                        STANDARD.encode([1; 16]),
                        STANDARD.encode([2; 16]),
                        "build-1".to_owned(),
                        "script-src".to_owned(),
                    ] {
                        assert!(!output.contains(&private));
                    }
                }
                Ok(())
            })
            .await
    }
}
