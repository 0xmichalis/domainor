mod authorization;

use std::collections::{BTreeMap, BTreeSet};

use percent_encoding::percent_decode_str;
use time::Date;
use url::{Host, Url};

use super::{Assessment, mail};
use crate::config::dns_name;
use crate::dns::Resolver;
use crate::report::DmarcStageStatus;

const MAX_DESTINATIONS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Enforcement {
    None,
    Quarantine,
    Reject,
}

impl Enforcement {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "quarantine" => Some(Self::Quarantine),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

struct Dispositions {
    domain: Enforcement,
    subdomain: Enforcement,
    nonexistent: Enforcement,
}

struct Policy<'a> {
    enforcement: Dispositions,
    fully_enforced: bool,
    rua: Option<&'a str>,
    psd: Psd,
}

#[derive(Clone, Copy)]
enum Psd {
    PublicSuffix,
    Organization,
    Unknown,
}

impl Psd {
    fn from_tags(tags: &BTreeMap<&str, &str>) -> Option<Self> {
        match tags.get("psd").copied().unwrap_or("u") {
            "y" => Some(Self::PublicSuffix),
            "n" => Some(Self::Organization),
            "u" => Some(Self::Unknown),
            _ => None,
        }
    }
}

fn single_record<'a>(records: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let mut candidates = records
        .into_iter()
        .filter(|r| mail::version_candidate(r, "DMARC1"));
    let record = candidates.next()?;
    (candidates.next().is_none() && mail::canonical_version(record, "v=DMARC1")).then_some(record)
}

fn record_tags(record: &str) -> Option<(BTreeMap<&str, &str>, Psd)> {
    if !mail::valid_tag_record_bytes(record) {
        return None;
    }
    let tags = mail::tags(record)?;
    if !tags
        .keys()
        .all(|key| key.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return None;
    }
    let psd = Psd::from_tags(&tags)?;
    Some((tags, psd))
}

fn enforcement(tags: &BTreeMap<&str, &str>) -> Option<Dispositions> {
    let domain = Enforcement::parse(tags.get("p")?)?;
    let subdomain = match tags.get("sp") {
        Some(value) => Enforcement::parse(value)?,
        None => domain,
    };
    let nonexistent = match tags.get("np") {
        Some(value) => Enforcement::parse(value)?,
        None => subdomain,
    };
    Some(Dispositions {
        domain,
        subdomain,
        nonexistent,
    })
}

fn discovered_psd(record: &str) -> Option<Psd> {
    let (tags, psd) = record_tags(record)?;
    // RFC 9989 §4.10.1 permits a non-enforcing fallback when reporting syntax is valid.
    let valid = enforcement(&tags).is_some()
        || tags
            .get("rua")
            .is_some_and(|rua| rua.split(',').any(valid_reporting_uri));
    valid.then_some(psd)
}

fn policy<'a>(records: impl IntoIterator<Item = &'a str>) -> Option<Policy<'a>> {
    let (tags, psd) = record_tags(single_record(records)?)?;
    let enforcement = enforcement(&tags)?;
    let testing = match tags.get("t").copied().unwrap_or("n") {
        "y" => true,
        "n" => false,
        _ => return None,
    };
    let pct = tags.get("pct").copied().unwrap_or("100");
    if pct.is_empty() || pct.len() > 3 || !pct.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let pct = pct.parse::<u8>().ok().filter(|pct| *pct <= 100)?;
    Some(Policy {
        enforcement,
        fully_enforced: !testing && pct == 100,
        rua: tags.get("rua").copied(),
        psd,
    })
}

fn report_uri(part: &str) -> Option<&str> {
    let part = part.trim();
    let uri = if let Some((uri, size)) = part.split_once('!') {
        let digits = size.trim_end_matches(['k', 'm', 'g', 't', 'K', 'M', 'G', 'T']);
        if digits.is_empty()
            || size.len() - digits.len() > 1
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        uri
    } else {
        part
    };
    if !uri
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b))
        || uri.match_indices('%').any(|(i, _)| {
            !uri.as_bytes()
                .get(i + 1..i + 3)
                .is_some_and(|escape| escape.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return None;
    }
    Some(uri)
}

fn report_host(part: &str) -> Option<String> {
    mailto_host(mailto_body(report_uri(part)?)?)
}

fn mailto_body(uri: &str) -> Option<&str> {
    let (scheme, body) = uri.split_once(':')?;
    scheme.eq_ignore_ascii_case("mailto").then_some(body)
}

fn valid_reporting_uri(part: &str) -> bool {
    let Some(uri) = report_uri(part) else {
        return false;
    };
    let Some(body) = mailto_body(uri) else {
        return Url::parse(uri).is_ok();
    };
    let Some((mailbox, headers)) = body.split_once('?') else {
        return mailto_host(body).is_some();
    };
    mailto_host(mailbox).is_some()
        && headers.split('&').all(|field| {
            field.split_once('=').is_some_and(|(name, value)| {
                name.bytes().chain(value.bytes()).all(mailto_data_byte)
            })
        })
}

fn mailto_data_byte(byte: u8) -> bool {
    // RFC 6068 §2 permits these characters and percent escapes in mailbox data.
    // DMARC reserves comma, semicolon and the obsolete size delimiter (RFC 9989 §4.8).
    byte.is_ascii_alphanumeric() || b"-._~%$'()*+:@".contains(&byte)
}

fn mailto_host(mailbox: &str) -> Option<String> {
    let (local, host) = mailbox.rsplit_once('@')?;
    if !local.bytes().all(mailto_data_byte)
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.%".contains(&b))
    {
        return None;
    }
    // report_uri has validated the escapes. Decode each component once after splitting.
    let local = percent_decode_str(local).decode_utf8().ok()?;
    if !valid_local_part(&local) {
        return None;
    }
    match Host::parse(host).ok()? {
        Host::Domain(host) => dns_name(&host, false).ok(),
        _ => None,
    }
}

fn valid_local_part(local: &str) -> bool {
    if let Some(quoted) = local.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut bytes = quoted.bytes();
        while let Some(byte) = bytes.next() {
            match byte {
                b'!' | b'#'..=b'[' | b']'..=b'~' => {}
                b'\\' if bytes.next().is_some_and(|b| b.is_ascii_graphic()) => {}
                _ => return false,
            }
        }
        return true;
    }
    local.split('.').all(|atom| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
    })
}

pub(super) struct Reports {
    hosts: BTreeSet<String>,
    psd: Psd,
}

impl Reports {
    pub(super) async fn check(
        self,
        resolver: Resolver<'_>,
        policy_domain: &str,
        result: &mut Assessment,
    ) {
        let mut denied = 0;
        let mut unavailable = false;
        if self.hosts.len() > MAX_DESTINATIONS {
            result.errors.push("dmarc_rua_destination_limit");
            unavailable = true;
        } else {
            let mut verifier = authorization::Verifier::new(resolver, policy_domain, self.psd);
            for host in &self.hosts {
                match verifier.authorized(host).await {
                    Ok(true) => {}
                    Ok(false) => denied += 1,
                    Err(_) => unavailable = true,
                }
            }
            if denied > 0 {
                result.findings.push(crate::report::Finding::new(
                    "dmarc_rua_unauthorized",
                    denied,
                    true,
                ));
            }
            if unavailable {
                result.errors.push("dmarc_rua_authorization_unverified");
            }
        }
        if let Some(stage) = &mut result.dmarc_stage
            && stage.status == DmarcStageStatus::Active
        {
            if denied > 0 {
                stage.status = DmarcStageStatus::Unmet;
            } else if unavailable {
                stage.status = DmarcStageStatus::Unverified;
            }
        }
    }
}

pub(super) fn assess<'a>(
    records: impl IntoIterator<Item = &'a str>,
    sends: bool,
    until: Option<Date>,
    today: Date,
    result: &mut Assessment,
) -> Option<Reports> {
    let Some(policy) = policy(records) else {
        result.require(false, "dmarc_policy_invalid");
        result.stage_status(DmarcStageStatus::Unmet);
        return None;
    };
    let quarantine = policy.enforcement.domain == Enforcement::Quarantine;
    let needs_rua = sends || quarantine && until.is_some();
    let mut hosts = BTreeSet::new();
    for host in policy
        .rua
        .into_iter()
        .flat_map(|r| r.split(','))
        .filter_map(report_host)
    {
        hosts.insert(host);
        if hosts.len() > MAX_DESTINATIONS {
            break;
        }
    }
    let reporting = !hosts.is_empty();
    result.require(!needs_rua || reporting, "dmarc_reporting_missing");

    let reject = policy.fully_enforced && policy.enforcement.domain == Enforcement::Reject;
    let active_approval = until.is_some_and(|until| today < until);
    let (mut status, finding) = if reject {
        (DmarcStageStatus::TargetMet, None)
    } else if active_approval {
        if quarantine && policy.fully_enforced {
            if reporting {
                (DmarcStageStatus::Active, None)
            } else {
                (DmarcStageStatus::Unmet, None)
            }
        } else {
            (DmarcStageStatus::Unmet, Some("dmarc_quarantine_required"))
        }
    } else if quarantine && policy.fully_enforced && until.is_some() {
        (DmarcStageStatus::Expired, Some("dmarc_quarantine_expired"))
    } else {
        (DmarcStageStatus::Unmet, Some("dmarc_reject_required"))
    };
    if finding.is_none()
        && (policy.enforcement.subdomain < policy.enforcement.domain
            || policy.enforcement.nonexistent < policy.enforcement.domain)
    {
        status = DmarcStageStatus::Unmet;
        result.require(false, "dmarc_subdomain_policy_weak");
    }
    result.stage_status(status);
    if let Some(code) = finding {
        result.require(false, code);
    }
    reporting.then_some(Reports {
        hosts,
        psd: policy.psd,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::security::tests::{MailReply, reply_with_mail};
    use crate::input::Result;
    use crate::net::DOH_PROVIDERS;
    use crate::report::DmarcStage;
    use crate::test_http::Fixture;
    use hickory_proto::op::Message;
    use time::Month;
    use tokio::time::Instant;

    #[tokio::test]
    async fn independent_malformed_mailbox_does_not_satisfy_active_stage() -> Result<()> {
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), |request| {
            reply_with_mail(request, |_| Some(MailReply::Absent))
        })
        .await?;
        let today =
            Date::from_calendar_date(2028, Month::February, 28).map_err(|_| "fixture_date")?;
        let expires = today.next_day().ok_or("fixture_expiry")?;
        fixture
            .run(async {
                let mut assessment = Assessment {
                    dmarc_stage: Some(DmarcStage {
                        target: "reject",
                        expires_on: expires.to_string(),
                        status: DmarcStageStatus::Unverified,
                    }),
                    ..Assessment::default()
                };
                let record = "v=DMARC1;p=quarantine;rua=mailto:reports%00@example.test";
                let reports = assess([record], true, Some(expires), today, &mut assessment);
                if let Some(reports) = reports {
                    let resolver =
                        Resolver::new(&fixture.client, Instant::now() + crate::dns::DOMAIN_BUDGET);
                    reports
                        .check(resolver, "example.test", &mut assessment)
                        .await;
                }
                assert_eq!(
                    assessment.dmarc_stage.map(|stage| stage.status),
                    Some(DmarcStageStatus::Unmet)
                );
                assert!(
                    assessment
                        .findings
                        .iter()
                        .any(|f| f.code == "dmarc_reporting_missing")
                );
                let findings =
                    serde_json::to_string(&assessment.findings).map_err(|_| "fixture_json")?;
                assert!(!findings.contains("reports%00") && !findings.contains("example.test"));
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn independent_invalid_parent_does_not_exempt_external_destination() -> Result<()> {
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), |request| {
            reply_with_mail(request, |owner| {
                Some(match owner {
                    "_dmarc.example.test." => MailReply::Txt("v=DMARC1;p=junk;psd=n"),
                    _ => MailReply::Absent,
                })
            })
        })
        .await?;
        fixture
            .run(async {
                let resolver =
                    Resolver::new(&fixture.client, Instant::now() + crate::dns::DOMAIN_BUDGET);
                let mut verifier =
                    authorization::Verifier::new(resolver, "blue.example.test", Psd::Unknown);
                assert!(!verifier.authorized("red.example.test").await?);
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn report_authorization_uses_only_eligible_parent_policies() -> Result<()> {
        use DmarcStageStatus::{Active, Unmet, Unverified};
        use MailReply::{Absent, Txt, Unavailable};
        let today =
            Date::from_calendar_date(2028, Month::February, 28).map_err(|_| "fixture_date")?;
        let expiry = today.next_day().ok_or("fixture_date")?;
        let record = "v=DMARC1;p=quarantine;rua=mailto:fixture%21reports@red.example.test";
        let auth_owner = "blue.example.test._report._dmarc.red.example.test.";

        let raw_parent =
            Txt("v=DMARC1;p=junk;psd=n;rua=mailto:%22fixture[box]%22@private-receiver.test");
        let encoded_parent =
            Txt("v=DMARC1;p=junk;psd=n;rua=mailto:%22fixture%5Bbox%5D%22@private-receiver.test");
        for (parent, authorization, status) in [
            (Txt("v=DMARC1;p=junk;psd=n"), Some(Absent), Unmet),
            (Txt("v=DMARC1;p=junk;psd=n"), Some(Txt("v=DMARC1")), Active),
            (Txt("v=DMARC1;p=reject;psd=n"), None, Active),
            (Txt("v=DMARC1;p=reject;sp=junk;psd=n"), Some(Absent), Unmet),
            (Txt("v=DMARC1;p=reject;np=junk;psd=n"), Some(Absent), Unmet),
            (
                Txt("v=DMARC1;p=junk;psd=n;rua=mailto:reports%00@red.example.test"),
                Some(Absent),
                Unmet,
            ),
            (raw_parent, Some(Absent), Unmet),
            (raw_parent, Some(Unavailable), Unverified),
            (encoded_parent, None, Active),
            (
                Txt("v=DMARC1;p=junk;psd=n;rua=mailto:reports@red.example.test"),
                None,
                Active,
            ),
            (
                Txt("v=DMARC1;psd=n;rua=https://reports.example.test/dmarc"),
                None,
                Active,
            ),
            (
                Txt("v=DMARC1;psd=n;rua=mailto:reports@red.example.test?subject=DMARC"),
                None,
                Active,
            ),
            (Unavailable, None, Unverified),
        ] {
            let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), move |request| {
                reply_with_mail(request, |owner| {
                    Some(match owner {
                        "_dmarc.example.test." => parent,
                        owner if owner == auth_owner => authorization.unwrap_or(Absent),
                        _ => Absent,
                    })
                })
            })
            .await?;
            fixture
                .run(async {
                    let mut result = Assessment {
                        dmarc_stage: Some(DmarcStage {
                            target: "reject",
                            expires_on: expiry.to_string(),
                            status: Unverified,
                        }),
                        ..Assessment::default()
                    };
                    let reports = assess([record], true, Some(expiry), today, &mut result)
                        .ok_or("fixture_reports")?;
                    let resolver =
                        Resolver::new(&fixture.client, Instant::now() + crate::dns::DOMAIN_BUDGET);
                    reports
                        .check(resolver, "blue.example.test", &mut result)
                        .await;
                    assert_eq!(result.dmarc_stage.map(|stage| stage.status), Some(status));
                    let finding = (status == Unmet).then_some("dmarc_rua_unauthorized");
                    assert!(result.findings.iter().map(|f| f.code.as_str()).eq(finding));
                    let error =
                        (status == Unverified).then_some("dmarc_rua_authorization_unverified");
                    assert!(result.errors.iter().copied().eq(error));
                    let json = serde_json::to_string(&(&result.findings, &result.errors))
                        .map_err(|_| "fixture_json")?;
                    assert!(!json.contains("fixture") && !json.contains("private-receiver"));
                    assert!(!json.contains("red.example.test"));

                    let requests = fixture.requests.lock().map_err(|_| "fixture_requests")?;
                    let mut checked_external_owner = false;
                    for request in requests.iter() {
                        let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
                        let owner = query
                            .queries
                            .first()
                            .ok_or("fixture_question")?
                            .name()
                            .to_ascii();
                        checked_external_owner |= owner == auth_owner;
                    }
                    assert_eq!(checked_external_owner, authorization.is_some());
                    Ok(())
                })
                .await?;
        }
        Ok(())
    }

    #[test]
    fn report_mailboxes_use_a_single_canonical_dns_host() {
        for (uri, host) in [
            ("MAILTO:reports@EXAMPLE.TEST.!10m", "example.test"),
            ("mailto:r%21s@%C3%A9xample.test", "xn--xample-9ua.test"),
            (
                "mailto:some%2500%2F%3F%23%26%3D@example.test",
                "example.test",
            ),
            ("mailto:reports%2Edmarc@example.test", "example.test"),
            ("mailto:%22not%40me%22@example.test", "example.test"),
            (
                "mailto:%22reports%5C%22desk%22@example.test",
                "example.test",
            ),
        ] {
            assert_eq!(report_host(uri).as_deref(), Some(host));
        }
        for uri in [
            "mailto:reports@example.test?cc=other@elsewhere.test",
            "mailto:reports@example.test#fragment",
            "mailto:?to=reports@example.test",
            "mailto:reports%Q@example.test",
            "mailto:reports%2@example.test",
            "mailto:reports%00@example.test",
            "mailto:reports%0d%0a@example.test",
            "mailto:reports%09@example.test",
            "mailto:reports%7F@example.test",
            "mailto:reports%20@example.test",
            "mailto:reports%FF@example.test",
            "mailto:reports%40example@example.test",
            "mailto:reports%2Cother@example.test",
            "mailto:reports%2E%2Eother@example.test",
            "mailto:%22reports%00%22@example.test",
            "mailto:%22reports%5C%22@example.test",
            "mailto:reports&other@example.test",
            "mailto:reports@example%00.test",
            "mailto:reports@192.0.2.1",
            "mailto:reports@example.test!stuff",
            "mailto:reports@example.test!!10m",
            "mailto:reports@outside.test@example.test",
            "https://example.test/reports",
        ] {
            assert_eq!(report_host(uri), None);
        }
    }

    #[test]
    fn quoted_report_mailboxes_require_uri_escaping() {
        let must_encode = b"!\"#%&,/;<=>?[\\]^`{|}";
        for byte in b'!'..=b'~' {
            let quoted_pair = if matches!(byte, b'"' | b'\\') {
                "%5C"
            } else {
                ""
            };
            let encoded = format!("mailto:%22test{quoted_pair}%{byte:02X}box%22@example.test");
            let raw = format!(
                "mailto:%22test{quoted_pair}{}box%22@example.test",
                char::from(byte)
            );
            let raw_valid = !must_encode.contains(&byte);
            assert!(report_host(&encoded).is_some(), "encoded byte 0x{byte:02X}");
            assert!(valid_reporting_uri(&encoded), "encoded byte 0x{byte:02X}");
            assert_eq!(
                report_host(&raw).is_some(),
                raw_valid,
                "raw byte 0x{byte:02X}"
            );
            assert_eq!(
                valid_reporting_uri(&raw),
                raw_valid,
                "raw byte 0x{byte:02X}"
            );
        }
    }

    #[test]
    fn quarantine_stage_requires_a_well_formed_reporting_uri() -> Result<()> {
        use DmarcStageStatus::{Active, Unmet, Unverified};
        let today =
            Date::from_calendar_date(2028, Month::February, 28).map_err(|_| "fixture_date")?;
        let expires = today.next_day().ok_or("fixture_expiry")?;
        for (mailbox, status) in [
            ("%22fixture[box]%22", Unmet),
            ("%22fixture%5Bbox%5D%22", Active),
        ] {
            let mut result = Assessment {
                dmarc_stage: Some(DmarcStage {
                    target: "reject",
                    expires_on: expires.to_string(),
                    status: Unverified,
                }),
                ..Assessment::default()
            };
            let record = format!("v=DMARC1;p=quarantine;rua=mailto:{mailbox}@example.test");
            let reports = assess([record.as_str()], true, Some(expires), today, &mut result);
            assert_eq!(reports.is_some(), status == Active);
            assert_eq!(result.dmarc_stage.map(|stage| stage.status), Some(status));
            let finding = (status == Unmet).then_some("dmarc_reporting_missing");
            assert!(result.findings.iter().map(|f| f.code.as_str()).eq(finding));
        }
        Ok(())
    }

    #[tokio::test]
    async fn authorization_budget_counts_unique_hosts_and_rejects_a_ninth() -> Result<()> {
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), |request| {
            reply_with_mail(request, |_| Some(MailReply::Txt("v=DMARC1")))
        })
        .await?;
        let today =
            Date::from_calendar_date(2028, Month::February, 28).map_err(|_| "fixture_date")?;
        fixture
            .run(async {
                let resolver =
                    Resolver::new(&fixture.client, Instant::now() + crate::dns::DOMAIN_BUDGET);
                let mut rua: Vec<_> = (0..MAX_DESTINATIONS)
                    .map(|n| format!("mailto:sender@receiver{n}.example"))
                    .collect();
                rua.push("mailto:another@RECEIVER0.example".to_owned());
                for exceeded in [false, true] {
                    if exceeded {
                        rua.push("mailto:next@overflow.example".to_owned());
                    }
                    let record = format!("v=DMARC1;p=reject;rua={}", rua.join(","));
                    let mut result = Assessment::default();
                    let reports = assess([record.as_str()], true, None, today, &mut result)
                        .ok_or("fixture_reports")?;
                    reports.check(resolver, "policy.test", &mut result).await;
                    assert!(result.findings.is_empty());
                    assert_eq!(
                        result.errors,
                        if exceeded {
                            vec!["dmarc_rua_destination_limit"]
                        } else {
                            vec![]
                        }
                    );
                }
                let requests = fixture.requests.lock().map_err(|_| "fixture_requests")?;
                let owners = requests
                    .iter()
                    .map(|request| {
                        let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
                        Ok(query
                            .queries
                            .first()
                            .ok_or("fixture_question")?
                            .name()
                            .to_ascii())
                    })
                    .collect::<Result<BTreeSet<_>>>()?;
                assert_eq!(owners.len(), MAX_DESTINATIONS);
                assert!(
                    !owners
                        .iter()
                        .any(|owner| owner.ends_with("overflow.example."))
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn tree_walk_recognizes_shared_and_separately_managed_organizations() -> Result<()> {
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), |request| {
            reply_with_mail(request, |owner| {
                Some(match owner {
                    "_dmarc.test." => MailReply::Txt("v=DMARC1;psd=y;p=none"),
                    "_dmarc.example.test." => MailReply::Txt("v=DMARC1;p=reject"),
                    "_dmarc.segregated.example.test." => MailReply::Txt("v=DMARC1;psd=n;p=reject"),
                    "_dmarc.unverified.example.test." => MailReply::Unavailable,
                    // The resolver has already synthesized the answer for the individual owner.
                    "blue.example.test._report._dmarc.receiver.other.test." => {
                        MailReply::Txt("v=DMARC1")
                    }
                    // This wildcard is shadowed by an existing node with no authorization TXT.
                    "*._report._dmarc.segregated.example.test." => MailReply::Txt("v=DMARC1"),
                    _ => MailReply::Absent,
                })
            })
        })
        .await?;
        fixture
            .run(async {
                let resolver =
                    Resolver::new(&fixture.client, Instant::now() + crate::dns::DOMAIN_BUDGET);
                let mut verifier =
                    authorization::Verifier::new(resolver, "blue.example.test", Psd::Unknown);
                for (target, expected) in [
                    ("receiver.example.test", Ok(true)),
                    ("receiver.other.test", Ok(true)),
                    ("segregated.example.test", Ok(false)),
                    ("unverified.example.test", Err("dns_insufficient_sources")),
                    ("a.b.c.d.e.f.g.h.i.example.test", Ok(true)),
                ] {
                    assert_eq!(verifier.authorized(target).await, expected);
                }
                let requests = fixture.requests.lock().map_err(|_| "fixture_requests")?;
                let names: BTreeSet<_> = requests
                    .iter()
                    .map(|request| {
                        let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
                        let owner = query
                            .queries
                            .first()
                            .ok_or("fixture_question")?
                            .name()
                            .to_ascii();
                        Ok(owner)
                    })
                    .collect::<Result<_>>()?;
                assert_eq!(
                    names,
                    [
                        "_dmarc.a.b.c.d.e.f.g.h.i.example.test.",
                        "_dmarc.e.f.g.h.i.example.test.",
                        "_dmarc.example.test.",
                        "_dmarc.f.g.h.i.example.test.",
                        "_dmarc.g.h.i.example.test.",
                        "_dmarc.h.i.example.test.",
                        "_dmarc.i.example.test.",
                        "_dmarc.other.test.",
                        "_dmarc.receiver.example.test.",
                        "_dmarc.receiver.other.test.",
                        "_dmarc.segregated.example.test.",
                        "_dmarc.test.",
                        "_dmarc.unverified.example.test.",
                        "blue.example.test._report._dmarc.receiver.other.test.",
                        "blue.example.test._report._dmarc.segregated.example.test.",
                    ]
                    .map(str::to_owned)
                    .into_iter()
                    .collect()
                );
                Ok(())
            })
            .await
    }

    #[test]
    fn requires_one_canonical_version_tag() {
        for (records, expected) in [
            (
                &["v=DMARC1; p=reject", "V=DMARC1; p=none"][..],
                Some("dmarc_policy_invalid"),
            ),
            (&[" v=DMARC1; p=reject"], Some("dmarc_policy_invalid")),
            (&["v = DMARC1; p=reject"], Some("dmarc_policy_invalid")),
            (&["V=DMARC1; p=reject"], Some("dmarc_policy_invalid")),
            (&["v=dmarc1; p=reject"], Some("dmarc_policy_invalid")),
            (&["v=DMARC1; p=reject"], None),
            (&["v=DMARC1 \t;p=reject"], None),
            (&["v=DMARC1; \tp \t=\treject"], None),
            (&["v=DMARC1;p=reject", "unrelated text"], None),
        ] {
            let mut result = Assessment::default();
            assess(records.iter().copied(), false, None, Date::MIN, &mut result);
            assert_eq!(
                result
                    .findings
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>(),
                expected.into_iter().collect::<Vec<_>>(),
                "{records:?}"
            );
        }
    }

    #[test]
    fn rejects_ambiguous_dmarc_tag_names_and_invalid_psd_values() {
        for record in [
            "v=DMARC1; p=reject; SP=none",
            "v=DMARC1; p=reject; Sp=none",
            "v=DMARC1; p=reject; NP=none",
            "v=DMARC1; p=reject; sp=reject; SP=none",
            "v=DMARC1; p=reject; PCT=0",
            "v=DMARC1; p=reject; T=y",
            "v=DMARC1; p=reject; Rua=mailto:a@example.test",
            "v=DMARC1; p=reject; P=none",
            "v=DMARC1; P=none; p=reject",
            "v=DMARC1; p=reject; psd=Y",
            "v=DMARC1; p=reject; psd=x",
            "v=DMARC1; p=reject; psd=Y; rua=mailto:a@example.test",
        ] {
            let mut result = Assessment::default();
            assert!(assess([record], false, None, Date::MIN, &mut result).is_none());
            assert_eq!(result.findings.len(), 1, "{record}");
            assert_eq!(result.findings[0].code, "dmarc_policy_invalid", "{record}");
            assert!(discovered_psd(record).is_none(), "{record}");
        }
        for (record, expected, reports) in [
            (
                "v=DMARC1; p=reject; sp=none",
                Some("dmarc_subdomain_policy_weak"),
                false,
            ),
            (
                "v=DMARC1; p=reject; np=none",
                Some("dmarc_subdomain_policy_weak"),
                false,
            ),
            (
                "v=DMARC1; p=reject; sp=reject; sp=none",
                Some("dmarc_policy_invalid"),
                false,
            ),
            (
                "v=DMARC1; p=reject; p=none",
                Some("dmarc_policy_invalid"),
                false,
            ),
            (
                "v=DMARC1; p=reject; pct=0",
                Some("dmarc_reject_required"),
                false,
            ),
            (
                "v=DMARC1; p=reject; t=y",
                Some("dmarc_reject_required"),
                false,
            ),
            ("v=DMARC1; p=reject; rua=mailto:a@example.test", None, true),
            ("v=DMARC1; p=reject; psd=u", None, false),
            ("v=DMARC1; p=reject; psd=y", None, false),
            ("v=DMARC1; p=reject; psd=n", None, false),
        ] {
            let mut result = Assessment::default();
            assert_eq!(
                assess([record], false, None, Date::MIN, &mut result).is_some(),
                reports,
                "{record}"
            );
            assert!(
                result.findings.iter().map(|f| f.code.as_str()).eq(expected),
                "{record}"
            );
        }
    }

    #[test]
    fn weak_subdomains_preserve_primary_enforcement_findings() -> Result<()> {
        use DmarcStageStatus::{Expired, Unmet, Unverified};

        let today =
            Date::from_calendar_date(2028, Month::February, 28).map_err(|_| "fixture_date")?;
        let tomorrow = today.next_day().ok_or("fixture_date")?;
        let quarantine = "v=DMARC1;p=quarantine;sp=none;rua=mailto:reports@example.test";
        for (record, until, status, code) in [
            (quarantine, None, None, "dmarc_reject_required"),
            (
                quarantine,
                Some(today),
                Some(Expired),
                "dmarc_quarantine_expired",
            ),
            (
                "v=DMARC1;p=quarantine;sp=none;pct=99;rua=mailto:reports@example.test",
                Some(tomorrow),
                Some(Unmet),
                "dmarc_quarantine_required",
            ),
        ] {
            let mut result = Assessment {
                dmarc_stage: until.map(|date| DmarcStage {
                    target: "reject",
                    expires_on: date.to_string(),
                    status: Unverified,
                }),
                ..Assessment::default()
            };
            let _reports = assess([record], false, until, today, &mut result);
            assert_eq!(result.dmarc_stage.map(|stage| stage.status), status);
            assert_eq!(
                result
                    .findings
                    .iter()
                    .map(|finding| finding.code.as_str())
                    .collect::<Vec<_>>(),
                [code]
            );
        }
        Ok(())
    }

    #[test]
    fn assesses_strict_and_staged_enforcement() -> Result<()> {
        use DmarcStageStatus::{Active, TargetMet, Unmet, Unverified};
        let today =
            Date::from_calendar_date(2028, Month::February, 28).map_err(|_| "fixture_date")?;
        let until = today.next_day().ok_or("fixture_date")?;
        let weak = Some("dmarc_subdomain_policy_weak");
        for (records, sends, staged, status, code) in [
            (
                &["v=DMARC1;p=quarantine;rua=mailto:reports@example.test"][..],
                false,
                true,
                Active,
                None,
            ),
            (
                &["v=DMARC1;p=quarantine;rua=mailto:reports@example.test"],
                false,
                false,
                Unverified,
                Some("dmarc_reject_required"),
            ),
            (&["v=DMARC1;p=reject"], false, true, TargetMet, None),
            (&["v=DMARC1;p=reject;sp=none"], false, true, Unmet, weak),
            (&["v=DMARC1;p=reject;np=none"], false, true, Unmet, weak),
            (
                &["v=DMARC1;p=reject;sp=quarantine"],
                false,
                true,
                Unmet,
                weak,
            ),
            (
                &["v=DMARC1;p=reject;sp=reject;np=reject"],
                false,
                true,
                TargetMet,
                None,
            ),
            (
                &["v=DMARC1;p=reject;sp=reject;np=quarantine"],
                false,
                true,
                Unmet,
                weak,
            ),
            (
                &["v=DMARC1;p=quarantine;sp=none;rua=mailto:reports@example.test"],
                false,
                true,
                Unmet,
                weak,
            ),
            (
                &["v=DMARC1;p=quarantine;sp=quarantine;rua=mailto:reports@example.test"],
                false,
                true,
                Active,
                None,
            ),
            (
                &["v=DMARC1;p=quarantine;sp=reject;np=none;rua=mailto:reports@example.test"],
                false,
                true,
                Unmet,
                weak,
            ),
            (
                &["v=DMARC1;p=quarantine;sp=reject;np=quarantine;rua=mailto:reports@example.test"],
                false,
                true,
                Active,
                None,
            ),
            (
                &["v=DMARC1;p=reject"],
                true,
                true,
                TargetMet,
                Some("dmarc_reporting_missing"),
            ),
            (
                &["v=DMARC1;p=quarantine"],
                false,
                true,
                Unmet,
                Some("dmarc_reporting_missing"),
            ),
            (
                &["v=DMARC1;p=quarantine;rua=sentinel-secret"],
                false,
                true,
                Unmet,
                Some("dmarc_reporting_missing"),
            ),
            (
                &["v=DMARC1;p=none"],
                false,
                true,
                Unmet,
                Some("dmarc_quarantine_required"),
            ),
            (
                &["v=DMARC1;p=quarantine;t=y;rua=mailto:reports@example.test"],
                false,
                true,
                Unmet,
                Some("dmarc_quarantine_required"),
            ),
            (
                &["v=DMARC1;p=quarantine;pct=99;rua=mailto:reports@example.test"],
                false,
                true,
                Unmet,
                Some("dmarc_quarantine_required"),
            ),
            (
                &["v=DMARC1;p=reject;t=y"],
                false,
                false,
                Unverified,
                Some("dmarc_reject_required"),
            ),
            (
                &["v=DMARC1;p=reject;pct=20"],
                false,
                false,
                Unverified,
                Some("dmarc_reject_required"),
            ),
            (
                &["v=DMARC1;p=reject;pct=101"],
                false,
                true,
                Unmet,
                Some("dmarc_policy_invalid"),
            ),
            (
                &["v=DMARC1;p=reject;sp=invalid"],
                false,
                true,
                Unmet,
                Some("dmarc_policy_invalid"),
            ),
            (
                &["v=DMARC1;p=quarantine;p=none"],
                false,
                true,
                Unmet,
                Some("dmarc_policy_invalid"),
            ),
            (
                &["v=DMARC1;p=reject", "v=DMARC1;p=quarantine"],
                false,
                true,
                Unmet,
                Some("dmarc_policy_invalid"),
            ),
            (&[], true, true, Unmet, Some("dmarc_policy_invalid")),
        ] {
            let mut result = Assessment {
                dmarc_stage: staged.then(|| DmarcStage {
                    target: "reject",
                    expires_on: until.to_string(),
                    status: Unverified,
                }),
                ..Assessment::default()
            };
            let _reports = assess(
                records.iter().copied(),
                sends,
                staged.then_some(until),
                today,
                &mut result,
            );
            assert_eq!(
                result.dmarc_stage.map(|s| s.status),
                staged.then_some(status),
                "{records:?}"
            );
            assert_eq!(
                result
                    .findings
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>(),
                code.into_iter().collect::<Vec<_>>(),
                "{records:?}"
            );
            assert!(result.findings.iter().all(|finding| finding.drift));
        }
        Ok(())
    }
}
