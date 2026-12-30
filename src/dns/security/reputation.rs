use futures_util::{StreamExt, stream};
use hickory_proto::rr::RecordType;

use super::Assessment;
use crate::config::Domain;
use crate::dns::{
    Resolver,
    evidence::{lookup, source},
    name,
};
use crate::net::QUAD9_PROTECTIVE;
use crate::report::{Evidence, Finding};

const CONCURRENCY: usize = 4;
const BLOCKED: &str = "quad9_policy_blocked";
const UNVERIFIED: &str = "quad9_reputation_unverified";

pub(super) async fn observe(resolver: Resolver<'_>, domain: &Domain) -> Assessment {
    let mut result = Assessment::default();
    if !domain.security.quad9_reputation {
        return result;
    }
    // The configuration already bounds the apex plus subdomains to 17 names.
    let mut replies = stream::iter(std::iter::once(&domain.name).chain(&domain.subdomains).map(
        |host| async move {
            let answer = match name(host) {
                Ok(owner) => resolver.quad9_reputation(&owner).await,
                Err(code) => Err(code),
            };
            (host, answer)
        },
    ))
    .buffer_unordered(CONCURRENCY);
    while let Some((host, answer)) = replies.next().await {
        let (code, drift, reason) = match answer {
            Ok(None) => continue,
            Ok(Some(reason)) => (BLOCKED, true, reason),
            Err(reason) => {
                if !result.errors.contains(&UNVERIFIED) {
                    result.errors.push(UNVERIFIED);
                }
                (UNVERIFIED, false, reason)
            }
        };
        let mut finding = Finding::new(code, 1, drift);
        finding.record_name = Some(host.clone());
        if let Ok(owner) = name(host) {
            let mut evidence = lookup(&owner, RecordType::A, reason);
            evidence
                .sources
                .push(source(QUAD9_PROTECTIVE.host.to_owned(), reason));
            finding.add_detail(Evidence::Lookup(evidence));
        }
        result.findings.push(finding);
    }
    result
        .findings
        .sort_by(|a, b| a.record_name.cmp(&b.record_name));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Result;
    use crate::net::DOH_PROVIDERS;
    use crate::report::exit_status;
    use crate::test_http::{Fixture, Request};
    use hickory_proto::op::{Edns, Message, OpCode, ResponseCode};
    use hickory_proto::rr::{
        RData, Record,
        rdata::{SOA, opt::EdnsOption},
    };
    use tokio::time::Instant;

    #[tokio::test]
    async fn review_keeps_protective_dns_separate_and_reports_partial_coverage() -> Result<()> {
        let mut hosts = DOH_PROVIDERS.map(|provider| provider.host).to_vec();
        hosts.push(QUAD9_PROTECTIVE.host);
        let fixture = Fixture::start(&hosts, |request| {
            if request.host != QUAD9_PROTECTIVE.host {
                return super::super::tests::reply_with_mail(request, |_| None);
            }
            assert_eq!(request.target, "/dns-query");
            assert!(request.authorization.is_none());
            let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
            let question = query.queries.first().ok_or("fixture_question")?;
            assert_eq!(question.query_type(), RecordType::A);
            let mut answer = Message::response(query.metadata.id, OpCode::Query);
            answer.add_query(question.clone());
            let zone = name("good.test")?;
            match question.name().to_ascii().as_str() {
                "good.test." => {
                    answer.metadata.response_code = ResponseCode::NXDomain;
                    // Documented legacy Quad9 block: no recursion or authority.
                }
                "api.good.test." => {
                    answer.metadata.response_code = ResponseCode::ServFail;
                    answer.metadata.recursion_available = true;
                    let mut edns = Edns::new();
                    edns.options_mut().insert(EdnsOption::Unknown(
                        15,
                        b"\x00\x0fsentinel-private-text".to_vec(),
                    ));
                    answer.set_edns(edns);
                }
                "absent.good.test." => {
                    answer.metadata.response_code = ResponseCode::NXDomain;
                    answer.metadata.recursion_available = true;
                    answer.add_authority(Record::from_rdata(
                        zone.clone(),
                        60,
                        RData::SOA(SOA::new(zone.clone(), zone, 1, 1, 1, 1, 1)),
                    ));
                }
                "offline.good.test." => {
                    return Ok(Request::response(
                        "503 Unavailable",
                        "",
                        b"sentinel-private-text",
                    ));
                }
                _ => return Err("unexpected_fixture_question"),
            }
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/dns-message\r\n",
                &answer.to_vec().map_err(|_| "fixture_encode")?,
            ))
        })
        .await?;
        let mut domain = Domain::for_review("good.test".into())?;
        domain.subdomains = ["api.good.test", "absent.good.test", "offline.good.test"]
            .map(str::to_owned)
            .to_vec();
        fixture
            .run(async {
                let before =
                    super::super::review(&fixture.client, std::slice::from_ref(&domain)).await;
                assert!(
                    !before[0]
                        .findings
                        .iter()
                        .any(|f| f.code.starts_with("quad9_"))
                );
                assert!(
                    !fixture
                        .requests
                        .lock()
                        .map_err(|_| "fixture_lock")?
                        .iter()
                        .any(|r| r.host == QUAD9_PROTECTIVE.host)
                );
                domain.security.quad9_reputation = true;
                let after =
                    super::super::review(&fixture.client, std::slice::from_ref(&domain)).await;
                let findings = &after[0].findings;
                assert_eq!(
                    findings
                        .iter()
                        .filter(|f| !f.code.starts_with("quad9_"))
                        .cloned()
                        .collect::<Vec<_>>(),
                    before[0].findings
                );
                let codes = findings
                    .iter()
                    .filter(|f| f.code.starts_with("quad9_"))
                    .map(|f| (f.code.as_str(), f.record_name.as_deref(), f.drift))
                    .collect::<Vec<_>>();
                assert_eq!(
                    codes,
                    [
                        (BLOCKED, Some("api.good.test"), true),
                        (BLOCKED, Some("good.test"), true),
                        (UNVERIFIED, Some("offline.good.test"), false)
                    ]
                );
                assert!(after[0].coverage_errors.contains(&UNVERIFIED));
                assert_eq!(exit_status(&after), 1);
                let json = serde_json::to_string(&after).map_err(|_| "fixture_json")?;
                assert!(json.contains("ede_blocked") && json.contains("legacy_blocked"));
                assert!(!json.contains("sentinel-private-text"));
                let domains = std::slice::from_ref(&domain);
                let reports = crate::review::json_reports(domains, None, &after)?;
                let json = serde_json::to_value(reports).map_err(|_| "fixture_json")?;
                assert_eq!(
                    json[0]["quad9_reputation_scope"],
                    "apex_and_configured_subdomains"
                );
                let mut checklist = Vec::new();
                crate::review::write(&mut checklist, domains, None, &after)?;
                let text = String::from_utf8(checklist).map_err(|_| "fixture_checklist")?;
                assert!(text.contains("Finding — quad9_policy_blocked (1) at api.good.test"));
                assert!(
                    text.contains(
                        "Coverage — quad9_reputation_unverified (1) at offline.good.test"
                    )
                );
                assert!(!text.contains("sentinel-private-text"));
                let requests = fixture.requests.lock().map_err(|_| "fixture_lock")?;
                assert_eq!(
                    requests
                        .iter()
                        .filter(|r| r.host == QUAD9_PROTECTIVE.host)
                        .count(),
                    4
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn expired_deadline_reports_every_name_without_network() -> Result<()> {
        let fixture = Fixture::start(&[QUAD9_PROTECTIVE.host], |_| {
            Err("unexpected_fixture_request")
        })
        .await?;
        let mut domain = Domain::for_review("good.test".into())?;
        domain.security.quad9_reputation = true;
        domain.subdomains = vec!["api.good.test".into()];
        let result = observe(Resolver::new(&fixture.client, Instant::now()), &domain).await;
        assert_eq!(result.errors, [UNVERIFIED]);
        assert_eq!(result.findings.len(), 2);
        assert!(result.findings.iter().all(|finding| !finding.drift));
        assert!(
            fixture
                .requests
                .lock()
                .map_err(|_| "fixture_lock")?
                .is_empty()
        );
        Ok(())
    }
}
