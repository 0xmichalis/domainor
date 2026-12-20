use base64::Engine;
use hickory_proto::rr::Name;
use mailrs_spf::{Mechanism, Qualifier, Record};
use reqwest::{Client, StatusCode};
use std::collections::BTreeMap;
use tokio::time::Instant;
use x509_parser::{
    prelude::{FromDer, SubjectPublicKeyInfo},
    public_key::PublicKey,
};

use crate::config::dns_name;
use crate::http;
use crate::input::Result;

// RFC 8461 §3.3 suggests a maximum policy body of 64 kilobytes.
const MAX_STS_POLICY_BYTES: usize = 64 * 1024;

// Some(false) is the explicit non-sending profile, v=spf1 -all.
pub(super) fn spf(records: &[&str]) -> Option<bool> {
    let mut policies = records.iter().copied().filter(|r| {
        r.split(' ')
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
    });
    let text = policies.next()?;
    if policies.next().is_some() || !text.bytes().all(|b| matches!(b, b' '..=b'~')) {
        return None;
    }
    let text = text.to_ascii_lowercase();
    if !valid_spf_terms(&text) {
        return None;
    }
    let policy = Record::parse(&text).ok()?;
    if !policy.mechanisms.iter().all(valid_spf_syntax) {
        return None;
    }
    if matches!(
        policy.mechanisms.as_slice(),
        [Mechanism::All {
            qualifier: Qualifier::Fail
        }]
    ) {
        return Some(false);
    }
    let mut sender = false;
    for mechanism in &policy.mechanisms {
        if let Mechanism::All { qualifier } = mechanism {
            return (sender && *qualifier != Qualifier::Pass).then_some(true);
        }
        if mechanism.qualifier() != Qualifier::Pass {
            continue;
        }
        let zero_prefix = match mechanism {
            Mechanism::Ip4 { prefix, .. } | Mechanism::Ip6 { prefix, .. } => *prefix == 0,
            Mechanism::A {
                ip4_prefix,
                ip6_prefix,
                ..
            }
            | Mechanism::Mx {
                ip4_prefix,
                ip6_prefix,
                ..
            } => *ip4_prefix == 0 || *ip6_prefix == 0,
            _ => false,
        };
        if zero_prefix {
            return None;
        }
        sender = true;
    }
    (sender || policy.redirect.as_deref().is_some_and(|s| !s.is_empty())).then_some(true)
}

fn valid_spf_terms(record: &str) -> bool {
    let mut exp_seen = false;
    for term in record.split(' ').skip(1).filter(|term| !term.is_empty()) {
        // An '=' in a mechanism argument may be part of a macro delimiter.
        let modifier = term.split_once('=').filter(|(name, _)| !name.contains(':'));
        if let Some((name, value)) = modifier {
            let mut bytes = name.bytes();
            if !bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                || matches!(name, "redirect" | "exp") && !valid_spf_domain(value)
            {
                return false;
            }
            // Record::parse rejects duplicate redirect modifiers.
            if name == "exp" {
                if exp_seen {
                    return false;
                }
                exp_seen = true;
            }
        } else if !valid_spf_directive(term) {
            return false;
        }
    }
    true
}

fn valid_spf_directive(term: &str) -> bool {
    let term = term.strip_prefix(['+', '-', '~', '?']).unwrap_or(term);
    let (name, suffix) = term.split_at(term.find([':', '/']).unwrap_or(term.len()));
    match name {
        "ip4" | "ip6" => suffix
            .rsplit_once('/')
            .is_none_or(|(_, length)| valid_spf_cidr_length(length)),
        "a" | "mx" => {
            let prefixes = if let Some(argument) = suffix.strip_prefix(':') {
                let (domain, prefixes) =
                    argument.split_at(argument.find('/').unwrap_or(argument.len()));
                if domain.is_empty() {
                    return false;
                }
                prefixes
            } else {
                suffix
            };
            if let Some(ip6) = prefixes.strip_prefix("//") {
                return valid_spf_cidr_length(ip6);
            }
            prefixes.is_empty()
                || prefixes.strip_prefix('/').is_some_and(|length| {
                    if let Some((ip4, ip6)) = length.split_once("//") {
                        valid_spf_cidr_length(ip4) && valid_spf_cidr_length(ip6)
                    } else {
                        valid_spf_cidr_length(length)
                    }
                })
        }
        "include" | "exists" => suffix.strip_prefix(':').is_some_and(valid_spf_domain),
        // Record::parse validates the remaining directives and rejects unknown mechanisms.
        _ => true,
    }
}

fn valid_spf_domain(value: &str) -> bool {
    // A slash can be a macro literal, but a bare CIDR suffix has no domain-end.
    !value.is_empty() && (!value.starts_with('/') || value.contains(['.', '%']))
}

fn valid_spf_cidr_length(length: &str) -> bool {
    length == "0"
        || length
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'1'..=b'9'))
            && length.bytes().all(|b| b.is_ascii_digit())
}

fn valid_spf_syntax(mechanism: &Mechanism) -> bool {
    match mechanism {
        Mechanism::Ip4 { prefix, .. } => *prefix <= 32,
        Mechanism::Ip6 { prefix, .. } => *prefix <= 128,
        Mechanism::A {
            ip4_prefix,
            ip6_prefix,
            ..
        }
        | Mechanism::Mx {
            ip4_prefix,
            ip6_prefix,
            ..
        } => *ip4_prefix <= 32 && *ip6_prefix <= 128,
        Mechanism::Include { .. } | Mechanism::Exists { .. } | Mechanism::All { .. } => true,
    }
}

const TAG_WHITESPACE: [char; 2] = [' ', '\t'];

pub(super) fn valid_tag_record_bytes(record: &str) -> bool {
    record.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
}

pub(super) fn tags(record: &str) -> Option<BTreeMap<&str, &str>> {
    let mut map = BTreeMap::new();
    for piece in record
        .trim_end_matches(TAG_WHITESPACE)
        .trim_suffix(';')
        .split(';')
    {
        let (key, value) = piece.split_once('=')?;
        let key = key.trim_matches(TAG_WHITESPACE);
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || map
                .insert(key, value.trim_matches(TAG_WHITESPACE))
                .is_some()
        {
            return None;
        }
    }
    Some(map)
}

pub(super) fn version(record: &str, value: &str) -> bool {
    version_tag(record).is_some_and(|(k, v)| k == "v" && v == value)
}

fn version_tag(record: &str) -> Option<(&str, &str)> {
    let (key, value) = record.split(';').next()?.split_once('=')?;
    Some((
        key.trim_matches(TAG_WHITESPACE),
        value.trim_matches(TAG_WHITESPACE),
    ))
}

pub(super) fn version_candidate(record: &str, value: &str) -> bool {
    // Non-ASCII whitespace can also signal intent. Validation checks the original bytes.
    version_tag(record).is_some_and(|(k, v)| {
        k.trim().eq_ignore_ascii_case("v") && v.trim().eq_ignore_ascii_case(value)
    })
}

pub(super) fn canonical_version(record: &str, prefix: &str) -> bool {
    record.strip_prefix(prefix).is_some_and(|tail| {
        tail.is_empty() || tail.trim_start_matches(TAG_WHITESPACE).starts_with(';')
    })
}

pub(super) fn dkim(records: &[&str]) -> Result<()> {
    let [text] = records else {
        return Err("multiple_records");
    };
    if !valid_tag_record_bytes(text) {
        return Err("malformed_key");
    }
    let Some(map) = tags(text) else {
        return Err("malformed_key");
    };
    let Some(value) = map.get("p") else {
        return Err("malformed_key");
    };
    if value.is_empty() {
        return Err("revoked_key");
    }
    if map.contains_key("v") && !version(text, "DKIM1")
        || map.get("h").is_some_and(|v| {
            !v.split(':')
                .any(|v| v.trim_matches(TAG_WHITESPACE) == "sha256")
        })
        || map.get("s").is_some_and(|v| {
            !v.split(':')
                .any(|v| matches!(v.trim_matches(TAG_WHITESPACE), "*" | "email"))
        })
        || map
            .get("t")
            .is_some_and(|v| v.split(':').any(|v| v.trim_matches(TAG_WHITESPACE) == "y"))
    {
        return Err("invalid_key_policy");
    }
    let key: String = value
        .chars()
        .filter(|c| !TAG_WHITESPACE.contains(c))
        .collect();
    let Ok(der) = base64::engine::general_purpose::STANDARD.decode(key) else {
        return Err("malformed_key");
    };
    let valid = match map.get("k").copied().unwrap_or("rsa") {
        "ed25519" => der.len() == 32 && der.iter().any(|b| *b != 0),
        "rsa" => SubjectPublicKeyInfo::from_der(&der).is_ok_and(|(tail,info)| {
            tail.is_empty() && matches!(info.parsed(), Ok(PublicKey::RSA(key)) if key.key_size() >= 1024 && key.try_exponent().is_ok_and(|e| e >= 3 && e % 2 == 1))
        }),
        _ => false,
    };
    if valid { Ok(()) } else { Err("malformed_key") }
}

pub(super) fn sts_record(records: &[&str]) -> (bool, bool) {
    let mut rows = records.iter().filter(|v| version_candidate(v, "STSv1"));
    let Some(row) = rows.next() else {
        return (false, false);
    };
    let valid = rows.next().is_none() && canonical_version(row, "v=STSv1") && valid_sts_fields(row);
    (true, valid)
}

fn valid_sts_fields(record: &str) -> bool {
    let mut fields = record.split_inclusive(';').map(|field| {
        let field = field.trim_start_matches(TAG_WHITESPACE);
        field
            .strip_suffix(';')
            .map_or(field, |part| part.trim_end_matches(TAG_WHITESPACE))
    });
    fields
        .clone()
        .all(|field| field.bytes().all(|b| matches!(b, b' '..=b'~')))
        && tags(record).is_some()
        && fields
            .find_map(|field| field.strip_prefix("id="))
            .is_some_and(|id| {
                (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
            })
}

pub(super) async fn fetch_sts(
    client: &Client,
    domain: &str,
    deadline: Instant,
) -> Result<Option<Vec<u8>>> {
    let response = http::read(
        client.get(format!("https://mta-sts.{domain}/.well-known/mta-sts.txt")),
        MAX_STS_POLICY_BYTES,
        deadline,
        true,
    )
    .await
    .map_err(|_| "mta_sts_fetch_failed")?;
    if response.status == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response
        .content_type()
        .is_ok_and(|(media, _)| media.eq_ignore_ascii_case("text/plain"))
    {
        return Err("mta_sts_content_type");
    }
    Ok(Some(response.bytes))
}

pub(super) fn sts_policy(body: &[u8], mx: Option<&[Name]>) -> bool {
    let Ok(body) = std::str::from_utf8(body) else {
        return false;
    };
    let mut fields = BTreeMap::new();
    let mut patterns = Vec::new();
    for line in body.lines().filter(|l| !l.is_empty()) {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.trim();
        if key == "mx" {
            let wildcard = value.starts_with("*.");
            let Ok(host) = dns_name(value.strip_prefix("*.").unwrap_or(value), false) else {
                return false;
            };
            if patterns.len() >= 128 {
                return false;
            }
            patterns.push((wildcard, host));
        } else if matches!(key, "mode" | "version" | "max_age")
            && fields.insert(key, value).is_some()
        {
            return false;
        }
    }
    fields.get("version") == Some(&"STSv1")
        && fields.get("mode") == Some(&"enforce")
        && fields.get("max_age").is_some_and(|v| {
            v.len() <= 10
                && v.bytes().all(|b| b.is_ascii_digit())
                && v.parse::<u64>().is_ok_and(|n| n > 0)
        })
        && !patterns.is_empty()
        && mx.is_none_or(|mx| {
            !mx.is_empty()
                && mx.iter().all(|exchange| {
                    let host = exchange.to_lowercase().to_ascii();
                    let host = host.trim_end_matches('.');
                    patterns.iter().any(|(wildcard, pattern)| {
                        if *wildcard {
                            host.split_once('.')
                                .is_some_and(|(_, suffix)| suffix == pattern)
                        } else {
                            host == pattern
                        }
                    })
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{Fixture, Request};
    use std::time::Duration;

    #[test]
    fn distinguishes_senders_reject_all_and_permissive_spf() {
        assert_eq!(
            spf(&["site-verification=abc", "v=spf1 include:out.test ~all"]),
            Some(true)
        );
        assert_eq!(spf(&["V=SPF1 -ALL"]), Some(false));
        for record in [
            "v=spf1 a/1 -all",
            "v=spf1 ip4:192.0.2.0/32 -all",
            "v=spf1 ip6:2001:db8::/128 -all",
            "v=spf1 ip4:192.0.2.0/32 -a/0 -all",
        ] {
            assert_eq!(spf(&[record]), Some(true), "{record}");
        }
        // A fail-qualified zero prefix grants no pass. The non-sending profile requires a lone -all.
        assert_eq!(spf(&["v=spf1 -a/0 -all"]), None);
        for records in [
            &["v=spf1 ip4:1.2.3.4 +all"][..],
            &["v=spf1 all -all"],
            &["v=spf1 ip4:0.0.0.0/0 -all"],
            &["v=spf1 a/0 -all"],
            &["v=spf1 mx/0 -all"],
            &["v=spf1 a//0 -all"],
            &["v=spf1 mx//0 -all"],
            &["v=spf1 ip4:192.0.2.1/33 -all"],
            &["v=spf1 ip6:2001:db8::1/129 -all"],
            &["v=spf1 include: -all"],
            &["v=spf1 exists: -all"],
            &["v=spf1 a -all -mx/33"],
            &["v=spf1 mystery:out.test -all"],
            &["v=spf1 -all", "v=spf1 -all"],
            &[],
        ] {
            assert_eq!(spf(records), None, "{records:?}");
        }
    }

    #[test]
    fn spf_validates_raw_directives_and_modifiers() {
        for record in [
            "v=spf1 ip4:192.0.2.1 -all=x",
            "v=spf1 redirect= -all",
            "v=spf1 ip4:192.0.2.0/032 -all",
            "v=spf1 ip6:2001:db8::/0128 -all",
            "v=spf1 a/024 -all",
            "v=spf1 a/+24 -all",
            "v=spf1 a/24//+64 -all",
            "v=spf1 exp=a.test exp=b.test a -all",
            "v=spf1 a -all redirect=a.test REDIRECT=b.test",
            "v=spf1 a -all exp=",
            "v=spf1 a -all exp=/24",
            "v=spf1 redirect=/24",
            "v=spf1 a: -all",
            "v=spf1 mx: -all",
            "v=spf1 a:/24 -all",
            "v=spf1 include:/24 -all",
            "v=spf1 exists:/24 -all",
            "v=spf1 a _extension=value -all",
            "v=spf1 a extension@name=value -all",
        ] {
            assert_eq!(spf(&[record]), None, "{record}");
        }
        for record in [
            "v=spf1 exists:%{i}.x.test -all",
            "v=spf1 include:%{d}.x.test -all",
            "v=spf1 include:%{d2r=/}.x.test -all",
            "v=spf1 include:/prefix.example -all",
            "v=spf1 redirect=spf.example.test",
            "v=spf1 a -all exp=explain.example.test",
            "v=spf1 a -all include:unused.example.test",
            "v=spf1 a all=x example.ext-1_= -all",
        ] {
            assert_eq!(spf(&[record]), Some(true), "{record}");
        }
        assert_eq!(spf(&["v=spf1 redirect=out.example.test -all"]), Some(false));
    }

    #[test]
    fn spf_checks_a_and_mx_prefix_boundaries() {
        for (term, expected) in [
            ("a/32", Some(true)),
            ("a//128", Some(true)),
            ("mx/32//128", Some(true)),
            ("a/33", None),
            ("a//129", None),
            ("mx/33", None),
            ("mx//129", None),
        ] {
            assert_eq!(spf(&[&format!("v=spf1 {term} -all")]), expected, "{term}");
        }
    }

    #[test]
    fn spf_requires_printable_ascii() {
        for record in [
            "v=spf1 -all\t",
            "v=spf1 -all\n",
            "v=spf1 -all example=\x7f",
            "v=spf1 -all example=é",
        ] {
            assert_eq!(spf(&[record]), None, "{record:?}");
        }
    }

    #[test]
    fn spf_checks_ipv6_prefix_boundaries() {
        for (record, expected) in [
            ("v=spf1 ip6:::/0 -all", None),
            ("v=spf1 ip6:8000::/1 -all", Some(true)),
            ("v=spf1 ip6:2001:db8::/064 -all", None),
            ("v=spf1 ip6:2001:db8::/64 -all", Some(true)),
        ] {
            assert_eq!(spf(&[record]), expected, "{record}");
        }
    }

    #[test]
    fn spf_rejects_malformed_addresses() {
        for record in [
            "v=spf1 ip4:999.0.2.1 -all",
            "v=spf1 ip6:2001:db8::1::2 -all",
        ] {
            assert_eq!(spf(&[record]), None, "{record}");
        }
    }

    #[test]
    fn rejects_revoked_duplicate_testing_and_malformed_signing_keys() {
        let encoded = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let key = format!("v=DKIM1; k=ed25519; p={encoded}");
        assert_eq!(dkim(&[&key]), Ok(()));
        assert_eq!(dkim(&[&key, &key]), Err("multiple_records"));
        assert_eq!(dkim(&["v=DKIM1;p="]), Err("revoked_key"));
        assert_eq!(dkim(&["p=YWJj"]), Err("malformed_key"));
        assert_eq!(dkim(&["p=***"]), Err("malformed_key"));
        assert_eq!(dkim(&[&format!("{key};t=y")]), Err("invalid_key_policy"));
        assert_eq!(dkim(&[&format!("{key};h=sha1")]), Err("invalid_key_policy"));
        assert_eq!(
            dkim(&[&format!("{key};s=other")]),
            Err("invalid_key_policy")
        );
    }

    #[test]
    fn dkim_requires_ascii_tag_whitespace() {
        let encoded = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        for record in [
            format!("\u{a0}v=DKIM1; k=ed25519; p={encoded}"),
            format!("v=DKIM1; k=ed25519;\u{2003}p={encoded}"),
            format!("v=DKIM1; k=ed25519; p={encoded}; h=\u{2003}sha256"),
        ] {
            assert_eq!(dkim(&[&record]), Err("malformed_key"), "{record:?}");
        }
        for whitespace in [' ', '\t'] {
            let record = format!(
                "{whitespace}v{whitespace}=DKIM1; k=ed25519;{whitespace}p={encoded}; \
                 h=sha1:{whitespace}sha256; s=other:{whitespace}email; t=s:{whitespace}x"
            );
            assert_eq!(dkim(&[&record]), Ok(()), "{record:?}");
        }
    }

    #[test]
    fn dkim_rejects_control_bytes_throughout_the_record() {
        let encoded = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let key = format!("v=DKIM1; k=ed25519; p={encoded}");
        for control in ["\n", "\r\n", "\x0c", "\x7f"] {
            for record in [
                format!("{key}; h=sha1:{control}sha256"),
                format!("{key}; s=other:{control}email"),
                format!("{key}; t=s:{control}x"),
                format!("{key}; {control}x=value"),
                format!("{key}{control}"),
            ] {
                assert_eq!(dkim(&[&record]), Err("malformed_key"), "{record:?}");
            }
        }
    }

    #[test]
    fn sts_requires_unique_discovery_enforce_and_mx_coverage() -> Result<()> {
        assert_eq!(
            sts_record(&["site-verification=irrelevant"]),
            (false, false)
        );
        for record in [
            "v=STSv1; id=1",
            "v=STSv1;id=1;",
            "v=STSv1 \t;\tid=1\t;\t",
            "v=STSv1; \tx = test\t; id=1",
        ] {
            assert_eq!(sts_record(&[record]), (true, true), "{record:?}");
        }
        for record in [
            " v=STSv1; id=1",
            "v = STSv1; id=1",
            "v=STSv1; id = 1",
            "v=STSv1; id= 1",
            "v=STSv1; id=1 ",
            "v=STSv1; id=1\t",
            "V=STSv1; id=1",
            "v=stsv1; id=1",
            "\u{a0}v=STSv1; id=1",
            "v=STSv1; id=1-2",
            "v=STSv1; id=",
            "v=STSv1; id=1; ext=a\tb",
            "v=STSv1; id=1\n",
            "v=STSv1; id=1; id=2",
            "v=STSv1; id=1; junk",
            "v=STSv1; id=1; a-b=c",
            "v=STSv1; id=1;;",
        ] {
            assert_eq!(sts_record(&[record]), (true, false), "{record:?}");
        }
        let max_id = "a".repeat(32);
        assert_eq!(sts_record(&[&format!("v=STSv1;id={max_id}")]), (true, true));
        assert_eq!(
            sts_record(&[&format!("v=STSv1;id={max_id}a")]),
            (true, false)
        );
        assert_eq!(sts_record(&["v=STSv1;id=x", "v=STSv1;id=y"]), (true, false));
        assert_eq!(
            sts_record(&["v=STSv1;id=x", "V = stsv1;id=y"]),
            (true, false)
        );
        let mx = [super::super::name("mail.example.test")?];
        let body = "version: STSv1\r\nmode: enforce\r\nmx: *.example.test\r\nmax_age: 86400\r\n";
        assert!(sts_policy(body.as_bytes(), Some(&mx)));
        for bad in [
            body.replace("enforce", "testing"),
            body.replace("*.example", "*.other"),
            body.replace("86400", "0"),
            format!("{body}mode: enforce\n"),
        ] {
            assert!(!sts_policy(bad.as_bytes(), Some(&mx)));
        }
        assert!(!sts_policy(body.as_bytes(), Some(&[])));
        Ok(())
    }

    #[tokio::test]
    async fn sts_fetch_enforces_policy_body_limit() -> Result<()> {
        const LIMIT: usize = 65_536;
        let fixture = Fixture::start(&["mta-sts.exact.test", "mta-sts.over.test"], |request| {
            assert_eq!(request.target, "/.well-known/mta-sts.txt");
            let size = match request.host.as_str() {
                "mta-sts.exact.test" => LIMIT,
                "mta-sts.over.test" => LIMIT + 1,
                _ => return Err("unexpected_fixture_host"),
            };
            Ok(Request::response(
                "200 OK",
                "Content-Type: text/plain\r\n",
                &vec![b'x'; size],
            ))
        })
        .await?;
        fixture
            .run(async {
                let deadline = Instant::now() + Duration::from_secs(5);
                assert_eq!(
                    fetch_sts(&fixture.client, "exact.test", deadline).await?,
                    Some(vec![b'x'; LIMIT])
                );
                assert_eq!(
                    fetch_sts(&fixture.client, "over.test", deadline).await,
                    Err("mta_sts_fetch_failed")
                );
                Ok(())
            })
            .await
    }
}
