mod policy;

use futures_util::{StreamExt, stream};
use reqwest::{Client, header::STRICT_TRANSPORT_SECURITY};
use serde::Serialize;
use tokio::time::{Instant, timeout_at};

use super::Assessment;
use crate::config::Domain;
use crate::report::{Evidence, Finding};
use policy::Policy;

// At most nine HTTPS lookups across three domains, leaving resolver slots
// for concurrent registration, mail and edge requests.
const CONCURRENCY: usize = 3;
const MAX_HEADER_BYTES: usize = 4096;
const YEAR: u64 = 365 * 24 * 60 * 60;
const UNVERIFIED: &str = "hsts_unverified";

#[derive(Clone, Copy, Default, Serialize)]
pub(crate) struct Summary {
    pub hosts: usize,
    failures: usize,
    warnings: usize,
    min_age_seconds: Option<u64>,
}

impl Summary {
    pub fn merge(&mut self, other: Self) {
        self.hosts += other.hosts;
        self.failures += other.failures;
        self.warnings += other.warnings;
        self.min_age_seconds = self
            .min_age_seconds
            .into_iter()
            .chain(other.min_age_seconds)
            .min();
    }
}

enum Observation {
    Unverified,
    Missing,
    Invalid,
    Policy(Policy),
}

async fn probe(client: &Client, host: &str, deadline: Instant) -> Observation {
    if Instant::now() >= deadline {
        return Observation::Unverified;
    }
    // The first HTTPS response sets policy for this host even on redirects
    // and errors. The shared client disables redirects. Never read the body.
    let request = client.get(format!("https://{host}/")).send();
    let Ok(Ok(response)) = timeout_at(deadline, request).await else {
        return Observation::Unverified;
    };
    let mut fields = response.headers().get_all(STRICT_TRANSPORT_SECURITY).iter();
    let Some(value) = fields.next() else {
        return Observation::Missing;
    };
    if fields.next().is_some() {
        return Observation::Invalid;
    }
    if value.len() > MAX_HEADER_BYTES {
        return Observation::Unverified;
    }
    policy::parse(value.as_bytes()).map_or(Observation::Invalid, Observation::Policy)
}

fn record(result: &mut Assessment, host: &str, apex: bool, observation: Observation) {
    let summary = &mut result.hsts;
    summary.hosts += 1;
    let mut report = |code: &str, drift, age| {
        let mut finding = Finding::new(code, 1, drift);
        finding.record_name = Some(host.to_owned());
        if let Some(max_age_seconds) = age {
            finding.add_detail(Evidence::Hsts {
                owner: host.to_owned(),
                max_age_seconds,
            });
        }
        result.findings.push(finding);
    };
    let failure = match observation {
        Observation::Unverified => {
            if result.errors.is_empty() {
                result.errors.push(UNVERIFIED);
            }
            UNVERIFIED
        }
        Observation::Missing => "hsts_missing",
        Observation::Invalid => "hsts_invalid",
        Observation::Policy(policy) => {
            let age = policy.max_age;
            summary.min_age_seconds = Some(summary.min_age_seconds.map_or(age, |min| min.min(age)));
            if age > 0 {
                if age < YEAR {
                    summary.warnings += 1;
                    report("hsts_short_max_age", false, Some(age));
                }
                if apex && !policy.include_subdomains {
                    report("hsts_subdomains_not_included", false, Some(age));
                }
                return;
            }
            "hsts_disabled"
        }
    };
    summary.failures += 1;
    report(failure, failure != UNVERIFIED, None);
}

pub(super) async fn observe(client: &Client, domain: &Domain, deadline: Instant) -> Assessment {
    let mut result = Assessment::default();
    if !domain.security.hsts {
        return result;
    }
    let hosts = std::iter::once(&domain.name).chain(&domain.subdomains);
    let mut replies =
        stream::iter(hosts.map(|host| async move { (host, probe(client, host, deadline).await) }))
            .buffer_unordered(CONCURRENCY);
    while let Some((host, observation)) = replies.next().await {
        record(&mut result, host, host == &domain.name, observation);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Result;
    use crate::net::DOH_PROVIDERS;
    use crate::report::exit_status;
    use crate::test_http::{Fixture, Request};
    use std::time::Duration;

    #[tokio::test]
    async fn first_response_sets_policy_even_for_redirects_and_errors() -> Result<()> {
        let sites = [
            "good.test",
            "a.good.test",
            "b.good.test",
            "c.good.test",
            "d.good.test",
            "e.good.test",
            "f.good.test",
            "g.good.test",
            "h.good.test",
        ];
        let mut hosts = DOH_PROVIDERS.map(|p| p.host).to_vec();
        hosts.extend(sites);
        let fixture = Fixture::start(&hosts, move |request| {
            let Some(index) = sites.iter().position(|&host| host == request.host) else {
                return super::super::tests::reply(request);
            };
            assert_eq!(request.target, "/");
            assert!(request.authorization.is_none());
            let status = if index < 2 {
                "308 Permanent Redirect"
            } else {
                "404 Not Found"
            };
            let field = "Strict-Transport-Security: ";
            let header = match index {
                0 => format!("{field}max-age=31535999\r\n"),
                1 => String::new(),
                2 => format!("{field}max-age=31536000\r\n"),
                3 => format!("{field}max-age=0; includeSubDomains\r\n"),
                4 => format!("{field}max-age=1\r\n{field}max-age=2\r\n"),
                5 => format!("{field}max-age=sentinel-secret\r\n"),
                6 | 7 => {
                    let prefix = "max-age=31536000;ext=";
                    let len = MAX_HEADER_BYTES + (index - 6);
                    format!("{field}{prefix}{}\r\n", "x".repeat(len - prefix.len()))
                }
                _ => format!("{field}max-age=1\r\n"),
            };
            let headers = format!("{header}Location: https://b.good.test/sentinel-secret\r\n");
            Ok(Request::response(status, &headers, b"sentinel-secret"))
        })
        .await?;
        let mut domain = Domain::for_review(sites[0].into())?;
        domain.subdomains = sites[1..].iter().map(|s| (*s).to_string()).collect();
        let skipped = observe(
            &fixture.client,
            &domain,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(skipped.hsts.hosts, 0);
        assert!(
            fixture
                .requests
                .lock()
                .map_err(|_| "fixture_lock")?
                .is_empty()
        );

        domain.security.hsts = true;
        let targets = super::super::review(&fixture.client, &[domain]).await;
        assert_eq!(exit_status(&targets), 1);
        assert_eq!(targets[0].coverage_errors, [UNVERIFIED]);
        let actual: Vec<_> = targets[0]
            .findings
            .iter()
            .filter(|f| f.code.starts_with("hsts_"))
            .map(|f| (f.code.as_str(), f.record_name.as_deref(), f.drift))
            .collect();
        assert_eq!(
            actual,
            [
                ("hsts_disabled", Some(sites[3]), true),
                ("hsts_invalid", Some(sites[4]), true),
                ("hsts_invalid", Some(sites[5]), true),
                ("hsts_missing", Some(sites[1]), true),
                ("hsts_short_max_age", Some(sites[0]), false),
                ("hsts_short_max_age", Some(sites[8]), false),
                ("hsts_subdomains_not_included", Some(sites[0]), false),
                (UNVERIFIED, Some(sites[7]), false),
            ]
        );
        let json = serde_json::to_string(&targets).map_err(|_| "fixture_json")?;
        assert!(json.contains("\"max_age_seconds\":31535999"));
        assert!(!json.contains("sentinel-secret"));
        Ok(())
    }

    #[tokio::test]
    async fn unreachable_hosts_and_deadlines_lose_coverage_without_policy_drift() -> Result<()> {
        let fixture = Fixture::start(&["good.test", "api.good.test"], |_| Ok(Vec::new())).await?;
        let mut domain = Domain::for_review("good.test".into())?;
        domain.security.hsts = true;
        domain.subdomains.push("api.good.test".into());
        for duration in [Duration::ZERO, Duration::from_secs(5)] {
            let reading = observe(&fixture.client, &domain, Instant::now() + duration).await;
            assert_eq!(reading.errors, [UNVERIFIED]);
            assert_eq!(reading.findings.len(), 2);
            assert!(
                reading
                    .findings
                    .iter()
                    .all(|f| !f.drift && f.code == UNVERIFIED)
            );
            assert_eq!(reading.hsts.hosts, 2);
            assert_eq!(reading.hsts.failures, 2);
            assert_eq!(reading.hsts.min_age_seconds, None);
            assert_eq!(
                fixture.requests.lock().map_err(|_| "fixture_lock")?.len(),
                if duration.is_zero() { 0 } else { 2 }
            );
        }
        Ok(())
    }

    #[test]
    fn active_apex_policy_with_subdomains_needs_no_preload() {
        let mut result = Assessment::default();
        record(
            &mut result,
            "good.test",
            true,
            Observation::Policy(Policy {
                max_age: YEAR,
                include_subdomains: true,
            }),
        );
        assert!(result.findings.is_empty() && result.errors.is_empty());
        assert_eq!(result.hsts.min_age_seconds, Some(YEAR));
    }
}
