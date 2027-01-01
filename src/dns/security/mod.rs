mod dmarc;
pub(crate) mod hsts;
mod mail;
mod reputation;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;

use futures_util::{StreamExt, stream};
use hickory_proto::rr::{Name, RData, RecordType};
use reqwest::Client;
use time::{Date, OffsetDateTime};
use tokio::time::Instant;

use super::{
    LookupResult, Resolver, Validation,
    caa::{CaaCache, CaaPolicy},
    evidence::safe_name,
    name, rdap, soa,
};
use crate::config::{Domain, dns_name};
use crate::edge::sha256;
use crate::input::Result;
use crate::report::{DmarcStage, DmarcStageStatus, Evidence, Finding, LookupEvidence, Target};

// One slot each for SPF, DMARC, MTA-STS and the first DKIM selector.
const MAIL_TXT_CONCURRENCY: usize = 4;
const PROTON_DKIM_SELECTORS: [&str; 3] = ["protonmail", "protonmail2", "protonmail3"];
const PROTON_DKIM_ZONE: &str = "domains.proton.ch";

// Store only digests. Mail records may contain reporting addresses.
pub type Snapshot = BTreeMap<String, String>;

struct MailObservation {
    snapshot: Snapshot,
    complete: bool,
    reports: Option<dmarc::Reports>,
}

#[derive(Default)]
pub struct Assessment {
    pub findings: Vec<Finding>,
    pub errors: Vec<&'static str>,
    pub snapshot: Option<Snapshot>,
    pub hsts: hsts::Summary,
    dmarc_stage: Option<DmarcStage>,
}

impl Assessment {
    fn stage_status(&mut self, status: DmarcStageStatus) {
        if let Some(stage) = &mut self.dmarc_stage {
            stage.status = status;
        }
    }

    fn require(&mut self, condition: bool, code: &str) {
        if !condition {
            self.findings.push(Finding::new(code, 1, true));
        }
    }

    fn read<T>(&mut self, answer: Result<T>) -> Option<T> {
        match answer {
            Ok(value) => Some(value),
            Err(code) => {
                if !self.errors.contains(&code) {
                    self.errors.push(code);
                }
                None
            }
        }
    }

    fn read_lookup<T>(&mut self, answer: LookupResult<T>) -> Option<T> {
        match answer {
            Ok(answer) => Some(answer),
            Err(failure) => {
                if !self.errors.contains(&failure.code) {
                    self.errors.push(failure.code);
                }
                self.findings.push(failure.finding());
                None
            }
        }
    }

    fn require_mail(&mut self, condition: bool, code: &str, owner: &str) {
        if !condition {
            self.findings
                .push(Finding::new(code, 1, true).with_detail(Evidence::Mail {
                    owner: owner.to_owned(),
                    reason: None,
                }));
        }
    }
}

pub async fn observe(
    client: &Client,
    domain: &Domain,
    deadline: Instant,
    previous: Option<&Snapshot>,
) -> Assessment {
    observe_at(
        client,
        domain,
        deadline,
        previous,
        OffsetDateTime::now_utc(),
    )
    .await
}

async fn observe_at(
    client: &Client,
    domain: &Domain,
    deadline: Instant,
    previous: Option<&Snapshot>,
    now: OffsetDateTime,
) -> Assessment {
    observe_with_reputation(
        client,
        domain,
        deadline,
        previous,
        now,
        reputation::observe(Resolver::new(client, deadline), domain),
    )
    .await
}

async fn observe_with_reputation(
    client: &Client,
    domain: &Domain,
    deadline: Instant,
    previous: Option<&Snapshot>,
    now: OffsetDateTime,
    reputation: impl Future<Output = Assessment>,
) -> Assessment {
    // Optional checks must not delay dependent DMARC authorization lookups.
    let (mut result, reputation, transport) = tokio::join!(
        observe_security(client, domain, deadline, previous, now),
        reputation,
        hsts::observe(client, domain, deadline),
    );
    result.hsts = transport.hsts;
    for check in [reputation, transport] {
        result.findings.extend(check.findings);
        result.errors.extend(check.errors);
    }
    result.findings.sort_by(|a, b| {
        a.code
            .cmp(&b.code)
            .then_with(|| a.record_name.cmp(&b.record_name))
    });
    result.errors.sort_unstable();
    result.errors.dedup();
    result
}

async fn observe_security(
    client: &Client,
    domain: &Domain,
    deadline: Instant,
    previous: Option<&Snapshot>,
    now: OffsetDateTime,
) -> Assessment {
    let mut result = Assessment {
        dmarc_stage: domain
            .security
            .dmarc_quarantine_until
            .map(|until| DmarcStage {
                target: "reject",
                expires_on: until.to_string(),
                status: DmarcStageStatus::Unverified,
            }),
        ..Assessment::default()
    };
    let Some(apex) = result.read(name(&domain.name)) else {
        return result;
    };
    let resolver = Resolver::new(client, deadline);
    let mut caa = CaaCache::new(resolver);
    let (validation, registration, issuers, mail) = tokio::join!(
        soa(resolver, &apex),
        assess_registration(client, domain, deadline, now.unix_timestamp()),
        caa.effective(&domain.name),
        assess_mail(client, resolver, domain, &mut result, deadline, now.date()),
    );
    if let Some(validation) = result.read_lookup(validation) {
        result.require(validation == Validation::Authenticated, "dnssec_required");
    }
    if let Some(policy) = result.read_lookup(issuers) {
        check_caa(
            &domain.name,
            &policy,
            domain.security.approved_cas.as_ref(),
            &mut result,
        );
    }
    result.findings.extend(registration.findings);
    for code in registration.errors {
        if !result.errors.contains(&code) {
            result.errors.push(code);
        }
    }
    if let Some(previous) = previous
        && let Some(changes) = mail_changes(previous, &mail.snapshot, mail.complete)
    {
        result.findings.push(changes);
    }
    result.snapshot = mail.complete.then_some(mail.snapshot);
    if let Some(reports) = mail.reports {
        let first = result.findings.len();
        reports.check(resolver, &domain.name, &mut result).await;
        add_dmarc_owner(&mut result.findings[first..], &domain.name);
    }
    result
}

async fn assess_registration(
    client: &Client,
    domain: &Domain,
    deadline: Instant,
    now: i64,
) -> Assessment {
    let mut result = Assessment::default();
    if let Some(policy) = &domain.security.registrar_expiry {
        let approved = (
            policy.approved.unix_timestamp(),
            policy.approved.nanosecond(),
        );
        let live = rdap::registrar_expiry(client, &policy.rdap_base, &domain.name, deadline).await;
        // A missing response or an unreviewed extension must never postpone an alert.
        let mut expiry = approved;
        if let Some(reported) = result.read(live) {
            result.require(reported == approved, "rdap_registrar_expiry_mismatch");
            expiry = approved.min(reported);
        }
        if let Some(code) = rdap::expiry_threshold(expiry.0, now) {
            result.require(false, code);
        }
        return result;
    }

    let registration = rdap::observe(client, domain, deadline).await;
    if matches!(registration, Err("rdap_approval_mismatch")) {
        result.require(false, "rdap_approval_mismatch");
    }
    match result.read(registration) {
        None | Some(rdap::Observation::Skipped) => {}
        Some(rdap::Observation::Absent) => result.require(false, "registration_required"),
        Some(rdap::Observation::Registered(registration)) => {
            if let Some(expiry) = registration.expiry() {
                if let Some(code) = rdap::expiry_threshold(expiry, now) {
                    result.require(false, code);
                }
            } else {
                result.errors.push("rdap_expiry_unpublished");
            }
            check_locks(
                registration.status.as_ref(),
                domain.security.registry_lock_required,
                &mut result,
            );
        }
    }
    result
}

fn check_caa(
    owner: &str,
    policy: &CaaPolicy<'_>,
    approved: Option<&BTreeSet<String>>,
    result: &mut Assessment,
) {
    if !policy
        .records
        .iter()
        .any(|row| row.tag.eq_ignore_ascii_case("issue"))
    {
        let mut finding = Finding::new("caa_issuer_restriction_required", 1, true);
        if policy.records.is_empty() {
            finding.add_detail(policy.evidence(owner, None));
        }
        for row in policy.records {
            finding.add_detail(policy.evidence(owner, Some(row)));
        }
        result.findings.push(finding);
    }
    let mut grant_seen = false;
    let mut unapproved = Finding::new("caa_issuer_unapproved", 1, true);
    let mut has_unapproved = false;
    let mut missing_approval = Finding::new("caa_approval_missing", 1, false);
    for row in policy.records.iter().filter(|row| {
        row.tag.eq_ignore_ascii_case("issue") || row.tag.eq_ignore_ascii_case("issuewild")
    }) {
        match row.value_as_issue() {
            Ok((None, _)) => {}
            Ok((Some(issuer), _))
                if dns_name(&issuer.to_ascii(), false)
                    .is_ok_and(|name| approved.is_none_or(|allowed| allowed.contains(&name))) =>
            {
                grant_seen = true;
                if approved.is_none() {
                    missing_approval.add_detail(policy.evidence(owner, Some(row)));
                }
            }
            _ => {
                unapproved.add_detail(policy.evidence(owner, Some(row)));
                has_unapproved = true;
                break;
            }
        }
    }
    if has_unapproved {
        result.findings.push(unapproved);
    }
    if grant_seen && approved.is_none() {
        result.errors.push("caa_approval_missing");
        result.findings.push(missing_approval);
    }
}

fn check_locks(
    status: Option<&BTreeSet<String>>,
    registry_required: bool,
    result: &mut Assessment,
) {
    let Some(status) = status else {
        result.errors.push("rdap_lock_status_unpublished");
        return;
    };
    result.require(
        status.contains("client transfer prohibited")
            || status.contains("server transfer prohibited"),
        "domain_transfer_unlocked",
    );
    if registry_required {
        result.require(
            [
                "server transfer prohibited",
                "server update prohibited",
                "server delete prohibited",
            ]
            .iter()
            .all(|lock| status.contains(*lock)),
            "registry_lock_incomplete",
        );
    }
}

fn txt_values(records: &[RData]) -> Vec<Vec<u8>> {
    let mut values: Vec<_> = records
        .iter()
        .filter_map(|record| match record {
            RData::TXT(txt) => Some(txt.txt_data.iter().flatten().copied().collect()),
            _ => None,
        })
        .collect();
    values.sort_unstable();
    values
}

async fn txt(resolver: Resolver<'_>, owner: &str) -> Result<Vec<Vec<u8>>> {
    let records = resolver.resolved(&name(owner)?, RecordType::TXT).await?;
    Ok(txt_values(&records))
}

fn add_dmarc_owner(findings: &mut [Finding], domain: &str) {
    for finding in findings {
        finding.add_detail(Evidence::Mail {
            owner: format!("_dmarc.{domain}"),
            reason: None,
        });
    }
}

fn digest_records(values: &[Vec<u8>]) -> String {
    // Hash each value first so boundaries are unambiguous, even for arbitrary TXT octets.
    let hashes: String = values.iter().map(|bytes| sha256(bytes)).collect();
    sha256(hashes.as_bytes())
}

// An exact, direct CNAME is needed for both the absent and the usable
// selector. Matching the provider suffix alone does not establish a group.
fn proton_dkim_group(evidence: &LookupEvidence) -> Option<&str> {
    let selector = evidence.selector.as_deref()?;
    if !PROTON_DKIM_SELECTORS.contains(&selector)
        || !evidence.aliases.is_empty()
        || evidence.aliases_omitted.is_some()
    {
        return None;
    }
    let (terminal_selector, rest) = evidence.terminal.as_deref()?.split_once(".domainkey.")?;
    let (group, zone) = rest.split_once('.')?;
    (terminal_selector == selector
        && !group.is_empty()
        && group.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && zone == PROTON_DKIM_ZONE)
        .then_some(group)
}

fn mail_changes(before: &Snapshot, after: &Snapshot, complete: bool) -> Option<Finding> {
    let mut finding = None;
    let owners: BTreeSet<_> = after
        .keys()
        .chain(before.keys().filter(|_| complete))
        .collect();
    for owner in owners {
        let reason = match (before.get(owner), after.get(owner)) {
            (Some(before), Some(after)) if before != after => "changed",
            (None, Some(_)) => "added",
            (Some(_), None) => "removed",
            _ => continue,
        };
        let finding = finding.get_or_insert_with(|| Finding::new("mail_records_changed", 1, true));
        if let Some(owner) = safe_name(owner) {
            finding.add_detail(Evidence::Mail {
                owner,
                reason: Some(reason.to_owned()),
            });
        }
    }
    finding
}

async fn assess_mail(
    client: &Client,
    resolver: Resolver<'_>,
    domain: &Domain,
    result: &mut Assessment,
    deadline: Instant,
    today: Date,
) -> MailObservation {
    let policy = &domain.security;
    let mut sends = policy.sends_mail;
    let mut snapshot = BTreeMap::new();
    let proton_rotation = PROTON_DKIM_SELECTORS
        .iter()
        .all(|selector| policy.dkim_selectors.contains(*selector));
    // Both collections are bounded by the validated selector limit.
    let mut usable_proton_groups = BTreeSet::new();
    let mut invalid_dkim = Vec::new();
    let mut questions = vec![
        (domain.name.clone(), "spf"),
        (format!("_dmarc.{}", domain.name), "dmarc"),
    ];
    questions.push((format!("_mta-sts.{}", domain.name), "sts"));
    questions.extend(
        policy
            .dkim_selectors
            .iter()
            .map(|selector| (format!("{selector}._domainkey.{}", domain.name), "dkim")),
    );
    let question_count = questions.len();
    let mut sts_published = false;
    let mut dmarc_records = None;
    let mut reads = stream::iter(questions.into_iter().map(|(owner, kind)| async move {
        match name(&owner) {
            Ok(question) => {
                let answer = resolver.resolved_lookup(&question, RecordType::TXT).await;
                Ok((owner, question, kind, answer))
            }
            Err(code) => Err(code),
        }
    }))
    .buffer_unordered(MAIL_TXT_CONCURRENCY);
    while let Some(read) = reads.next().await {
        let Some((owner, question, kind, answer)) = result.read(read) else {
            continue;
        };
        let answer = if kind == "dmarc" {
            answer.map_err(|mut failure| {
                failure.evidence.terminal = None;
                failure.evidence.authority_zone = None;
                failure.evidence.aliases.clear();
                failure.evidence.aliases_omitted = None;
                failure.evidence.sources.clear();
                failure
            })
        } else {
            answer
        };
        let Some(answer) = result.read_lookup(answer) else {
            continue;
        };
        let values = txt_values(&answer.records);
        snapshot.insert(owner.clone(), digest_records(&values));
        if kind == "dmarc" {
            dmarc_records = Some(values);
            continue;
        }
        let strings: Vec<_> = values.iter().map(|v| String::from_utf8_lossy(v)).collect();
        let texts: Vec<_> = strings.iter().map(|s| s.as_ref()).collect();
        match kind {
            "spf" => {
                let profile = mail::spf(&texts);
                result.require_mail(
                    profile.is_some() && sends.is_none_or(|role| Some(role) == profile),
                    "spf_policy_invalid",
                    &owner,
                );
                if sends.is_none() {
                    sends = profile;
                }
            }
            "dkim" => {
                let validity = if values.is_empty() {
                    Err(answer.outcome)
                } else {
                    mail::dkim(&texts)
                };
                if let Err(reason) = validity {
                    invalid_dkim.push((owner, answer.evidence(&question, RecordType::TXT, reason)));
                } else if proton_rotation
                    && let Some(group) = proton_dkim_group(&answer.evidence(
                        &question,
                        RecordType::TXT,
                        answer.outcome,
                    ))
                {
                    usable_proton_groups.insert(group.to_owned());
                }
            }
            _ => {
                let (present, valid) = mail::sts_record(&texts);
                sts_published = present;
                if present || policy.mta_sts_sha256.is_some() {
                    result.require_mail(valid, "mta_sts_discovery_invalid", &owner);
                }
            }
        }
    }
    for (owner, evidence) in invalid_dkim {
        let inactive = proton_rotation
            && matches!(evidence.outcome.as_str(), "nxdomain" | "no_data")
            && evidence.authority_zone.as_deref() == Some(PROTON_DKIM_ZONE)
            && proton_dkim_group(&evidence)
                .is_some_and(|group| usable_proton_groups.contains(group));
        let code = if inactive {
            "dkim_selector_inactive"
        } else {
            "dkim_selector_invalid"
        };
        let mut finding = Finding::new(code, 1, !inactive);
        finding.record_name = Some(owner);
        finding.add_detail(Evidence::Lookup(evidence));
        result.findings.push(finding);
    }
    let reports = dmarc_records.and_then(|records| {
        let records: Vec<_> = records.iter().map(|v| String::from_utf8_lossy(v)).collect();
        let first = result.findings.len();
        let reports = dmarc::assess(
            records.iter().map(|record| record.as_ref()),
            sends == Some(true),
            policy.dmarc_quarantine_until,
            today,
            result,
        );
        add_dmarc_owner(&mut result.findings[first..], &domain.name);
        reports
    });
    if sends == Some(true) && policy.dkim_selectors.is_empty() {
        result.errors.push("dkim_selectors_unknown");
    }
    let mx = match name(&domain.name) {
        Ok(apex) => result
            .read_lookup(resolver.resolved_lookup(&apex, RecordType::MX).await)
            .map(|answer| answer.records),
        Err(code) => {
            result.errors.push(code);
            None
        }
    };
    if !sts_published
        && policy.mta_sts_sha256.is_none()
        && mx.as_ref().is_some_and(|mx| {
            mx.iter()
                .any(|r| matches!(r,RData::MX(mx) if !mx.exchange.is_root()))
        })
    {
        result
            .findings
            .push(Finding::new("mta_sts_not_advertised", 1, false));
    }
    if sts_published || policy.mta_sts_sha256.is_some() {
        let response = mail::fetch_sts(client, &domain.name, deadline).await;
        let response = result.read(response);
        if let Some(Some(bytes)) = response {
            if let Some(expected) = &policy.mta_sts_sha256 {
                result.require(sha256(&bytes) == *expected, "mta_sts_policy_unapproved");
            } else {
                result.errors.push("mta_sts_approval_missing");
            }
            let exchanges: Option<Vec<Name>> = mx.map(|rows| {
                rows.into_iter()
                    .filter_map(|r| match r {
                        RData::MX(mx) => Some(mx.exchange),
                        _ => None,
                    })
                    .collect()
            });
            result.require(
                mail::sts_policy(&bytes, exchanges.as_deref()),
                "mta_sts_enforcement_invalid",
            );
        } else if response.is_some() {
            result.require(false, "mta_sts_policy_missing");
        }
    }
    MailObservation {
        complete: snapshot.len() == question_count,
        snapshot,
        reports,
    }
}

pub async fn review(client: &Client, domains: &[Domain]) -> Vec<Target> {
    review_at(client, domains, OffsetDateTime::now_utc()).await
}

async fn review_at(client: &Client, domains: &[Domain], now: OffsetDateTime) -> Vec<Target> {
    let deadline = Instant::now() + std::time::Duration::from_secs(240);
    let mut targets: Vec<_> = stream::iter(domains.iter().map(|domain: &Domain| async move {
        let reading = observe_at(
            client,
            domain,
            deadline.min(Instant::now() + super::DOMAIN_BUDGET),
            None,
            now,
        )
        .await;
        Target {
            kind: "security",
            host: Some(domain.name.clone()),
            findings: reading.findings,
            coverage_errors: reading.errors,
            dmarc_stage: reading.dmarc_stage,
        }
    }))
    .buffer_unordered(3)
    .collect()
    .await;
    targets.sort_by(|a, b| a.host.cmp(&b.host));
    targets
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::{Check, Config, DomainSecurity, RegistrarExpiry};
    use crate::net::DOH_PROVIDERS;
    use crate::report::exit_status;
    use crate::state::{Store, Update};
    use crate::test_http::{Fixture, Request};
    use hickory_proto::op::{Message, OpCode};
    use hickory_proto::rr::{
        Record,
        rdata::{CAA, CNAME, SOA, TXT},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    };
    use time::{Duration, Month};

    #[test]
    fn txt_digest_is_stable_for_distinct_values() -> Result<()> {
        let original = [
            txt_rdata(&["v=spf1 -all"])?,
            txt_rdata(&["unrelated text"])?,
        ];
        let reordered = [
            txt_rdata(&["unrelated ", "text"])?,
            txt_rdata(&["v=spf1", " -all"])?,
        ];
        let values = txt_values(&original);
        assert_eq!(values, txt_values(&reordered));
        assert_eq!(
            digest_records(&values),
            "d9d972afc18074d6a53d59f7c6d623c2a0c7a21ec701d84142a817b7cb426c1f"
        );
        let duplicate = txt_values(&[
            original[0].clone(),
            original[1].clone(),
            reordered[1].clone(),
        ]);
        assert_eq!(
            duplicate,
            [b"unrelated text".as_slice(), b"v=spf1 -all", b"v=spf1 -all"]
        );
        assert_ne!(digest_records(&values), digest_records(&duplicate));
        Ok(())
    }

    #[test]
    fn distinguishes_unpublished_locks_and_unapproved_issuers() -> Result<()> {
        let mut result = Assessment::default();
        check_locks(None, true, &mut result);
        assert_eq!(result.errors, ["rdap_lock_status_unpublished"]);
        check_locks(Some(&BTreeSet::new()), true, &mut result);
        let granted = CAA::new_issue(false, Some(name("issuer.test")?), Vec::new());
        let denied = CAA::new_issue(false, None, Vec::new());
        let approval = BTreeSet::new();
        for record in [denied, granted] {
            let policy = CaaPolicy {
                records: std::slice::from_ref(&record),
                policy_owner: Some("policy.test"),
            };
            check_caa("example.test", &policy, Some(&approval), &mut result);
        }
        assert_eq!(
            result
                .findings
                .iter()
                .map(|f| f.code.as_str())
                .collect::<Vec<_>>(),
            [
                "domain_transfer_unlocked",
                "registry_lock_incomplete",
                "caa_issuer_unapproved"
            ]
        );
        let finding = serde_json::to_value(&result.findings[2]).map_err(|_| "fixture_report")?;
        assert_eq!(finding["details"][0]["policy_owner"], "policy.test");
        assert_eq!(finding["details"][0]["property"]["tag"], "issue");
        assert_eq!(finding["details"][0]["property"]["issuer"], "issuer.test");
        Ok(())
    }

    fn registration(host: &str) -> String {
        serde_json::json!({"objectClassName":"domain","ldhName":host,"status":["client transfer prohibited"],"events":[{"eventAction":"expiration","eventDate":"2099-01-01T00:00:00Z"}]}).to_string()
    }

    pub(crate) fn reply(request: &Request) -> Result<Vec<u8>> {
        reply_with_mail(request, |_| None)
    }

    #[derive(Clone, Copy)]
    pub(super) enum MailReply {
        Txt(&'static str),
        TxtRecords(&'static [&'static [&'static str]]),
        Absent,
        Unavailable,
    }

    fn txt_rdata(parts: &[&str]) -> Result<RData> {
        TXT::try_new(parts.iter().map(|part| part.as_bytes()))
            .map(RData::TXT)
            .map_err(|_| "fixture_txt")
    }

    pub(super) fn reply_with_mail(
        request: &Request,
        txt: impl FnOnce(&str) -> Option<MailReply>,
    ) -> Result<Vec<u8>> {
        assert!(request.authorization.is_none());
        if request.host == "registry.test" {
            let domain = request
                .target
                .strip_prefix("/domain/")
                .ok_or("fixture_rdap_url")?;
            return Ok(Request::response(
                "200 OK",
                "Content-Type: application/rdap+json\r\n",
                registration(domain).as_bytes(),
            ));
        }
        let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
        let q = query.queries.first().ok_or("fixture_question")?;
        let owner = q.name().to_ascii();
        let bad = owner.ends_with("bad.test.");
        if bad && owner.starts_with("_mta-sts.") {
            return Ok(Request::response("503 Unavailable", "", b"sentinel-secret"));
        }
        let mut answer = Message::response(query.metadata.id, OpCode::Query);
        answer.add_query(q.clone());
        answer.metadata.recursion_available = true;
        answer.metadata.authentic_data = !bad;
        let zone = owner
            .trim_end_matches('.')
            .rsplit('.')
            .next()
            .ok_or("fixture_zone")?;
        let apex = name(zone)?;
        let soa = RData::SOA(SOA::new(apex.clone(), apex.clone(), 1, 1, 1, 1, 1));
        let data = match q.query_type() {
            RecordType::SOA => Some(soa.clone()),
            RecordType::CAA => Some(RData::CAA(CAA::new_issue(false, None, Vec::new()))),
            RecordType::TXT => {
                match txt(&owner).unwrap_or_else(|| {
                    if owner.starts_with("_mta-sts.") {
                        return MailReply::Absent;
                    }
                    MailReply::Txt(if owner.starts_with("_dmarc.") {
                        if bad {
                            "v=DMARC1;p=none;rua=mailto:sentinel-secret@good.test"
                        } else {
                            "v=DMARC1;p=reject"
                        }
                    } else {
                        "v=spf1 -all"
                    })
                }) {
                    MailReply::Txt(text) => Some(txt_rdata(&[text])?),
                    MailReply::TxtRecords(records) => {
                        for parts in records {
                            answer.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                txt_rdata(parts)?,
                            ));
                        }
                        None
                    }
                    MailReply::Absent => None,
                    MailReply::Unavailable => {
                        return Ok(Request::response("503 Unavailable", "", b"sentinel-secret"));
                    }
                }
            }
            _ => None,
        };
        if let Some(data) = data {
            answer.add_answer(Record::from_rdata(q.name().clone(), 60, data));
        } else if answer.answers.is_empty() {
            answer.add_authority(Record::from_rdata(apex, 60, soa));
        }
        Ok(Request::response(
            "200 OK",
            "Content-Type: application/dns-message\r\n",
            &answer.to_vec().map_err(|_| "fixture_encode")?,
        ))
    }

    #[tokio::test]
    async fn duplicate_joined_txt_records_invalidate_each_mail_policy() -> Result<()> {
        let duplicates = Arc::new(AtomicU8::new(0));
        let mut hosts = DOH_PROVIDERS.map(|p| p.host).to_vec();
        hosts.push("mta-sts.good.test");
        let fixture = Fixture::start(&hosts, {
            let duplicates = Arc::clone(&duplicates);
            move |request| {
                if request.host == "mta-sts.good.test" {
                    assert_eq!(request.target, "/.well-known/mta-sts.txt");
                    return Ok(Request::response("404 Not Found", "", b""));
                }
                reply_with_mail(request, |owner| {
                    let records: &'static [&[&str]] = match owner {
                        "good.test." => &[&["v=spf1 -all"], &["v=spf1", " -all"]],
                        "_dmarc.good.test." => {
                            &[&["v=DMARC1;p=reject"], &["v=DMARC1;", "p=reject"]]
                        }
                        "mail._domainkey.good.test." => &[
                            &["v=DKIM1;k=ed25519;p=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="],
                            &[
                                "v=DKIM1;k=ed25519;",
                                "p=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
                            ],
                        ],
                        "_mta-sts.good.test." => &[&["v=STSv1;id=1"], &["v=STSv1;", "id=1"]],
                        _ => return None,
                    };
                    Some(MailReply::TxtRecords(
                        if duplicates.load(Ordering::Relaxed) == 0 {
                            &records[..1]
                        } else {
                            records
                        },
                    ))
                })
            }
        })
        .await?;
        let domain = Domain {
            name: "good.test".to_owned(),
            rdap_base: None,
            rdap_approval: None,
            evidence_sources: Default::default(),
            ct_reference: None,
            dns: true,
            ct: false,
            txt_names: Vec::new(),
            subdomains: Vec::new(),
            allowed_wildcards: BTreeSet::new(),
            security: DomainSecurity {
                dkim_selectors: BTreeSet::from(["mail".to_owned()]),
                ..Default::default()
            },
        };
        fixture
            .run(async {
                let poll = |previous| {
                    observe(
                        &fixture.client,
                        &domain,
                        Instant::now() + super::super::DOMAIN_BUDGET,
                        previous,
                    )
                };
                let single = poll(None).await;
                assert_eq!(
                    single
                        .findings
                        .iter()
                        .map(|f| f.code.as_str())
                        .collect::<Vec<_>>(),
                    ["mta_sts_policy_missing"]
                );
                let before = single.snapshot.ok_or("fixture_snapshot")?;
                duplicates.store(1, Ordering::Relaxed);
                let duplicate = poll(Some(&before)).await;
                assert_eq!(
                    duplicate
                        .findings
                        .iter()
                        .map(|f| f.code.as_str())
                        .collect::<Vec<_>>(),
                    [
                        "dkim_selector_invalid",
                        "dmarc_policy_invalid",
                        "mail_records_changed",
                        "mta_sts_discovery_invalid",
                        "mta_sts_policy_missing",
                        "spf_policy_invalid",
                    ]
                );
                let after = duplicate.snapshot.ok_or("fixture_snapshot")?;
                for (owner, code) in [
                    ("good.test", "spf_policy_invalid"),
                    ("_dmarc.good.test", "dmarc_policy_invalid"),
                    ("mail._domainkey.good.test", "dkim_selector_invalid"),
                    ("_mta-sts.good.test", "mta_sts_discovery_invalid"),
                ] {
                    assert_ne!(before.get(owner), after.get(owner), "{owner}");
                    let finding = duplicate
                        .findings
                        .iter()
                        .find(|f| f.code == code)
                        .ok_or("fixture_finding")?;
                    assert!(finding.drift);
                    let json = serde_json::to_value(finding).map_err(|_| "fixture_report")?;
                    if code == "dkim_selector_invalid" {
                        assert_eq!(finding.record_name.as_deref(), Some(owner));
                        assert_eq!(json["details"][0]["outcome"], "multiple_records");
                    } else {
                        assert_eq!(json["details"][0]["owner"], owner);
                    }
                }
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn review_reports_each_domain_and_preserves_known_warnings_on_probe_failure() -> Result<()>
    {
        let mut hosts = DOH_PROVIDERS.map(|p| p.host).to_vec();
        hosts.push("registry.test");
        let fixture = Fixture::start(&hosts, reply).await?;
        let dir = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let mut domains = Vec::new();
        for host in ["good.test", "bad.test"] {
            let approval = dir.path().join(host);
            std::fs::write(&approval, registration(host)).map_err(|_| "fixture_write")?;
            domains.push(Domain {
                name: host.to_owned(),
                rdap_base: Some("https://registry.test/".into()),
                rdap_approval: Some(approval),
                evidence_sources: Default::default(),
                ct_reference: None,
                dns: true,
                ct: false,
                txt_names: Vec::new(),
                subdomains: Vec::new(),
                allowed_wildcards: BTreeSet::new(),
                security: Default::default(),
            });
        }
        fixture
            .run(async {
                let targets = review(&fixture.client, &domains).await;
                assert_eq!(targets.len(), 2);
                assert_eq!(targets[0].host.as_deref(), Some("bad.test"));
                assert_eq!(targets[0].coverage_errors, ["dns_insufficient_sources"]);
                let codes: BTreeSet<_> = targets[0]
                    .findings
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect();
                assert_eq!(
                    codes,
                    BTreeSet::from([
                        "dmarc_reject_required",
                        "dns_insufficient_sources",
                        "dnssec_required"
                    ])
                );
                assert_eq!(exit_status(&targets), 1);
                assert!(targets[1].coverage_errors.is_empty());
                assert!(targets[1].findings.is_empty());
                assert_eq!(exit_status(&targets[1..]), 0);
                assert!(
                    !serde_json::to_string(&targets)
                        .map_err(|_| "fixture_report")?
                        .contains("sentinel-secret")
                );
                let old = BTreeMap::from([("good.test".to_owned(), "old".to_owned())]);
                let read = observe(
                    &fixture.client,
                    &domains[0],
                    Instant::now() + super::super::DOMAIN_BUDGET,
                    Some(&old),
                )
                .await;
                assert!(read.snapshot.is_some());
                assert_eq!(read.findings.len(), 1);
                assert_eq!(read.findings[0].code, "mail_records_changed");
                let first =
                    serde_json::to_value(&read.findings[0]).map_err(|_| "fixture_report")?;
                assert_eq!(first["count"], 1);
                assert_eq!(
                    first["details"],
                    serde_json::json!([
                        {"kind":"mail", "owner":"_dmarc.good.test", "reason":"added"},
                        {"kind":"mail", "owner":"_mta-sts.good.test", "reason":"added"},
                        {"kind":"mail", "owner":"good.test", "reason":"changed"}
                    ])
                );
                domains[0].rdap_base = None;
                domains[0].rdap_approval = None;
                let read = observe(
                    &fixture.client,
                    &domains[0],
                    Instant::now() + super::super::DOMAIN_BUDGET,
                    Some(&old),
                )
                .await;
                assert!(read.errors.is_empty());
                assert!(read.snapshot.is_some());
                assert_eq!(
                    serde_json::to_value(&read.findings[0]).map_err(|_| "fixture_report")?,
                    first
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn registrar_expiry_cannot_delay_a_reviewed_deadline_or_imply_lock_coverage() -> Result<()>
    {
        let fixture = Fixture::start(&["registrar.test"], |request| {
            assert!(request.authorization.is_none());
            let mode = request
                .target
                .strip_suffix("/domain/good.test")
                .ok_or("fixture_path")?;
            let event = |date: &str| {
                serde_json::json!({
                    "eventAction":"registrar expiration", "eventDate": date,
                })
            };
            let approved = event("2028-02-29T01:00:00+01:00");
            let earlier = event("2028-02-28T00:00:00Z");
            let events = match mode {
                "/same" | "/wrong" => vec![approved],
                "/sooner" => vec![earlier],
                "/later" => vec![event("2029-03-01T00:00:00Z")],
                "/ambiguous" => vec![earlier, approved],
                "/missing" => vec![serde_json::json!({
                    "eventAction":"expiration", "eventDate":"2028-02-29T00:00:00Z",
                })],
                "/offline" => {
                    return Ok(Request::response("503 Unavailable", "", b"sentinel-secret"));
                }
                _ => return Err("fixture_mode"),
            };
            let body = serde_json::json!({
                "objectClassName":"domain",
                "ldhName": if mode == "/wrong" {"other.test"} else {"good.test"},
                "events":events,
                "status":["active"],
                "secureDNS":{"delegationSigned":false},
            });
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/rdap+json\r\n",
                body.to_string().as_bytes(),
            ))
        })
        .await?;
        let mut domain = Domain::for_review("good.test".into())?;
        let approved =
            OffsetDateTime::from_unix_timestamp(1_835_395_200).map_err(|_| "fixture_date")?;
        let deadline = Instant::now() + super::super::DOMAIN_BUDGET;
        let mismatch = "rdap_registrar_expiry_mismatch";
        for (mode, days, expected, error) in [
            ("same", 91, vec![], None),
            ("same", 90, vec!["rdap_expires_90d"], None),
            ("sooner", 8, vec![mismatch, "rdap_expires_7d"], None),
            ("later", 7, vec![mismatch, "rdap_expires_7d"], None),
            (
                "missing",
                0,
                vec!["rdap_expired"],
                Some("rdap_registrar_expiry_unpublished"),
            ),
            (
                "ambiguous",
                91,
                vec![],
                Some("rdap_registrar_expiry_ambiguous"),
            ),
            ("wrong", 91, vec![], Some("rdap_wrong_domain")),
            ("offline", 0, vec!["rdap_expired"], Some("http_status")),
        ] {
            domain.security.registrar_expiry = Some(RegistrarExpiry {
                rdap_base: format!("https://registrar.test/{mode}/"),
                approved,
            });
            let now = approved.unix_timestamp() - days * 86_400;
            let report = assess_registration(&fixture.client, &domain, deadline, now).await;
            assert_eq!(report.errors, error.as_slice(), "{mode}");
            let codes: Vec<_> = report.findings.iter().map(|f| f.code.as_str()).collect();
            assert_eq!(codes, expected, "{mode}");
            assert!(matches!(
                rdap::observe(&fixture.client, &domain, deadline).await?,
                rdap::Observation::Skipped
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn mail_drift_uses_successful_txt_reads_despite_coverage_errors() -> Result<()> {
        const NO_EXPIRY: &str = r#"{"objectClassName":"domain","ldhName":"good.test","status":["client transfer prohibited"]}"#;
        let mode = Arc::new(AtomicU8::new(0));
        let mut hosts = DOH_PROVIDERS.map(|p| p.host).to_vec();
        hosts.push("registry.test");
        let fixture = Fixture::start(&hosts, {
            let mode = Arc::clone(&mode);
            move |request| {
                if request.host == "registry.test" {
                    assert_eq!(request.target, "/domain/good.test");
                    return Ok(Request::response(
                        "200 OK",
                        "Content-Type: application/rdap+json\r\n",
                        NO_EXPIRY.as_bytes(),
                    ));
                }
                let step = mode.load(Ordering::Relaxed);
                reply_with_mail(request, |owner| match owner {
                    "good.test." if matches!(step, 1 | 2) => Some(MailReply::Txt("V=SPF1 -ALL")),
                    "_mta-sts.good.test." if step >= 2 => Some(MailReply::Unavailable),
                    _ => None,
                })
            }
        })
        .await?;
        let dir = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let approval = dir.path().join("good.test");
        std::fs::write(&approval, NO_EXPIRY).map_err(|_| "fixture_write")?;
        let domain = Domain {
            name: "good.test".to_owned(),
            rdap_base: Some("https://registry.test/".into()),
            rdap_approval: Some(approval),
            evidence_sources: Default::default(),
            ct_reference: None,
            dns: true,
            ct: false,
            txt_names: Vec::new(),
            subdomains: Vec::new(),
            allowed_wildcards: BTreeSet::new(),
            security: Default::default(),
        };
        fixture
            .run(async {
                let poll = |previous| {
                    observe(
                        &fixture.client,
                        &domain,
                        Instant::now() + super::super::DOMAIN_BUDGET,
                        previous,
                    )
                };
                let seed = poll(None).await;
                assert_eq!(seed.errors, ["rdap_expiry_unpublished"]);
                assert!(seed.findings.is_empty());
                let before = seed.snapshot.ok_or("fixture_snapshot")?;
                assert!(before.contains_key("_mta-sts.good.test"));

                mode.store(1, Ordering::Relaxed);
                let full = poll(Some(&before)).await;
                assert_eq!(full.errors, ["rdap_expiry_unpublished"]);
                let after = full.snapshot.ok_or("fixture_snapshot")?;
                assert_ne!(before.get("good.test"), after.get("good.test"));
                assert_eq!(full.findings.len(), 1);
                assert_eq!(full.findings[0].code, "mail_records_changed");
                let drift =
                    serde_json::to_value(&full.findings[0]).map_err(|_| "fixture_report")?;
                assert_eq!(
                    drift["details"],
                    serde_json::json!([
                        {"kind": "mail", "owner": "good.test", "reason": "changed"}
                    ])
                );

                for step in [2, 3] {
                    mode.store(step, Ordering::Relaxed);
                    let partial = poll(Some(&before)).await;
                    assert_eq!(
                        partial.errors,
                        ["dns_insufficient_sources", "rdap_expiry_unpublished"]
                    );
                    assert!(partial.snapshot.is_none());
                    let findings =
                        serde_json::to_value(&partial.findings).map_err(|_| "fixture_report")?;
                    assert_eq!(findings[0]["code"], "dns_insufficient_sources");
                    assert_eq!(findings[0]["details"][0]["owner"], "_mta-sts.good.test");
                    assert_eq!(findings[0]["details"][0]["record_type"], "TXT");
                    if step == 2 {
                        assert_eq!(partial.findings.len(), 2);
                        assert_eq!(findings[1], drift);
                    } else {
                        assert_eq!(partial.findings.len(), 1);
                    }
                }
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn review_explains_dkim_selector_failures_at_their_terminal_owner() -> Result<()> {
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|provider| provider.host), |request| {
            let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
            let q = query.queries.first().ok_or("fixture_question")?;
            if q.query_type() != RecordType::TXT {
                return reply(request);
            }
            let owner = q.name().to_ascii();
            let mut answer = Message::response(query.metadata.id, OpCode::Query);
            answer.add_query(q.clone());
            answer.metadata.recursion_available = true;
            let record = match owner.as_str() {
                "rotated._domainkey.good.test." => {
                    Some(RData::CNAME(CNAME(name("hop.provider.test")?)))
                }
                "hop.provider.test." => Some(RData::CNAME(CNAME(name("retired.provider.test")?))),
                "unverified._domainkey.good.test." => {
                    Some(RData::CNAME(CNAME(name("unavailable.provider.test")?)))
                }
                "unavailable.provider.test." => {
                    return Ok(Request::response("503 Unavailable", "", b"sentinel-opaque"));
                }
                "malformed._domainkey.good.test." => Some(RData::TXT(
                    TXT::try_new(std::iter::once(b"v=DKIM1;p=sentinel-opaque".as_slice()))
                        .map_err(|_| "fixture_txt")?,
                )),
                "revoked._domainkey.good.test." => Some(RData::TXT(
                    TXT::try_new(std::iter::once(b"v=DKIM1;p=".as_slice()))
                        .map_err(|_| "fixture_txt")?,
                )),
                "empty._domainkey.good.test." => None,
                "retired.provider.test." => {
                    answer.metadata.response_code = hickory_proto::op::ResponseCode::NXDomain;
                    None
                }
                _ => return reply(request),
            };
            if let Some(record) = record {
                answer.add_answer(Record::from_rdata(q.name().clone(), 60, record));
            } else {
                let zone = name(if owner.ends_with("provider.test.") {
                    "provider.test"
                } else {
                    "good.test"
                })?;
                let soa = SOA::new(zone.clone(), zone.clone(), 1, 1, 1, 1, 1);
                answer.add_authority(Record::from_rdata(zone, 60, RData::SOA(soa)));
            }
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/dns-message\r\n",
                &answer.to_vec().map_err(|_| "fixture_encode")?,
            ))
        })
        .await?;
        let domain: Domain = toml::from_str("name = 'good.test'\n[security]\ndkim_selectors = ['rotated', 'empty', 'revoked', 'malformed', 'unverified']")
            .map_err(|_| "fixture_domain")?;
        fixture
            .run(async {
                let targets = review(&fixture.client, &[domain]).await;
                let report = serde_json::to_value(&targets[0]).map_err(|_| "fixture_report")?;
                let findings = report["findings"].as_array().ok_or("fixture_findings")?;
                assert_eq!(
                    report["coverage_errors"],
                    serde_json::json!(["dns_insufficient_sources"])
                );
                for (selector, outcome) in [
                    ("rotated", "nxdomain"),
                    ("empty", "no_data"),
                    ("revoked", "revoked_key"),
                    ("malformed", "malformed_key"),
                    ("unverified", "dns_insufficient_sources"),
                ] {
                    let finding = findings
                        .iter()
                        .find(|finding| finding["details"][0]["selector"] == selector)
                        .ok_or("fixture_selector")?;
                    let detail = &finding["details"][0];
                    assert_eq!(detail["outcome"], outcome);
                    assert_eq!(detail["owner"], format!("{selector}._domainkey.good.test"));
                    assert_eq!(detail["record_type"], "TXT");
                    if selector == "rotated" {
                        assert_eq!(detail["terminal"], "retired.provider.test");
                        assert_eq!(detail["authority_zone"], "provider.test");
                        assert_eq!(detail["aliases"], serde_json::json!(["hop.provider.test"]));
                    }
                    if selector == "unverified" {
                        assert_eq!(finding["drift"], false);
                        assert_eq!(detail["terminal"], "unavailable.provider.test");
                        let sources = detail["sources"].as_array().ok_or("fixture_sources")?;
                        assert_eq!(sources.len(), 3);
                        assert!(
                            sources
                                .iter()
                                .all(|source| source["outcome"] == "http_status")
                        );
                    } else {
                        assert_eq!(finding["code"], "dkim_selector_invalid");
                    }
                }
                assert!(!report.to_string().contains("sentinel-opaque"));
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn review_accepts_only_corroborated_proton_rotation_absence() -> Result<()> {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum Scenario {
            InactiveNxdomain,
            InactiveNoData,
            NoUsableKey,
            MissingCname,
            DifferentGroup,
            RevokedKey,
            DnsUnavailable,
            WrongAuthorityZone,
        }
        let mode = Arc::new(std::sync::Mutex::new(Scenario::InactiveNxdomain));
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|provider| provider.host), {
            let mode = Arc::clone(&mode);
            move |request| {
                let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
                let q = query.queries.first().ok_or("fixture_question")?;
                if q.query_type() != RecordType::TXT {
                    return reply(request);
                }
                let owner = q.name().to_ascii();
                let mode = *mode.lock().map_err(|_| "fixture_mode")?;
                let mut answer = Message::response(query.metadata.id, OpCode::Query);
                answer.add_query(q.clone());
                answer.metadata.recursion_available = true;
                let (record, zone) =
                    if let Some(selector) = owner.strip_suffix("._domainkey.good.test.") {
                        if !PROTON_DKIM_SELECTORS.contains(&selector) {
                            return reply(request);
                        }
                        if selector == "protonmail" && mode == Scenario::MissingCname {
                            (None, "good.test")
                        } else {
                            let group =
                                if selector == "protonmail" && mode == Scenario::DifferentGroup {
                                    "different"
                                } else {
                                    "fixture"
                                };
                            let target = format!("{selector}.domainkey.{group}.{PROTON_DKIM_ZONE}");
                            (Some(RData::CNAME(CNAME(name(&target)?))), "good.test")
                        }
                    } else if let Some((selector, rest)) = owner.split_once(".domainkey.")
                        && PROTON_DKIM_SELECTORS.contains(&selector)
                        && rest.ends_with(".domains.proton.ch.")
                    {
                        let mut zone = PROTON_DKIM_ZONE;
                        let record = if mode == Scenario::NoUsableKey || selector == "protonmail" {
                            match mode {
                                Scenario::RevokedKey => Some("v=DKIM1;p="),
                                Scenario::DnsUnavailable => {
                                    return Ok(Request::response(
                                        "503 Unavailable",
                                        "",
                                        b"unavailable",
                                    ));
                                }
                                _ => {
                                    if mode != Scenario::InactiveNoData {
                                        answer.metadata.response_code =
                                            hickory_proto::op::ResponseCode::NXDomain;
                                    }
                                    if mode == Scenario::WrongAuthorityZone {
                                        zone = "proton.ch";
                                    }
                                    None
                                }
                            }
                        } else {
                            Some("v=DKIM1;k=ed25519;p=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=")
                        };
                        let record = record
                            .map(|value| TXT::try_new(std::iter::once(value.as_bytes())))
                            .transpose()
                            .map_err(|_| "fixture_txt")?
                            .map(RData::TXT);
                        (record, zone)
                    } else {
                        return reply(request);
                    };
                if let Some(record) = record {
                    answer.add_answer(Record::from_rdata(q.name().clone(), 60, record));
                } else {
                    let zone = name(zone)?;
                    let soa = SOA::new(zone.clone(), zone.clone(), 1, 1, 1, 1, 1);
                    answer.add_authority(Record::from_rdata(zone, 60, RData::SOA(soa)));
                }
                Ok(Request::response(
                    "200 OK",
                    "Content-Type: application/dns-message\r\n",
                    &answer.to_vec().map_err(|_| "fixture_encode")?,
                ))
            }
        })
        .await?;
        let domain: Domain = toml::from_str(
            "name = 'good.test'\n[security]\ndkim_selectors = ['protonmail', 'protonmail2', 'protonmail3']",
        )
        .map_err(|_| "fixture_domain")?;
        fixture
            .run(async {
                for (scenario, reason, inactive) in [
                    (Scenario::InactiveNxdomain, "nxdomain", true),
                    (Scenario::InactiveNoData, "no_data", true),
                    (Scenario::NoUsableKey, "nxdomain", false),
                    (Scenario::MissingCname, "no_data", false),
                    (Scenario::DifferentGroup, "nxdomain", false),
                    (Scenario::RevokedKey, "revoked_key", false),
                    (Scenario::DnsUnavailable, "dns_insufficient_sources", false),
                    (Scenario::WrongAuthorityZone, "nxdomain", false),
                ] {
                    *mode.lock().map_err(|_| "fixture_mode")? = scenario;
                    let targets = review(&fixture.client, std::slice::from_ref(&domain)).await;
                    let report = serde_json::to_value(&targets[0]).map_err(|_| "fixture_report")?;
                    let findings = report["findings"].as_array().ok_or("fixture_findings")?;
                    let finding = findings
                        .iter()
                        .find(|finding| finding["details"][0]["selector"] == "protonmail")
                        .ok_or("fixture_selector")?;
                    let code = if inactive {
                        "dkim_selector_inactive"
                    } else if scenario == Scenario::DnsUnavailable {
                        "dns_insufficient_sources"
                    } else {
                        "dkim_selector_invalid"
                    };
                    assert_eq!(finding["code"], code, "scenario {scenario:?}");
                    assert_eq!(
                        finding["details"][0]["outcome"], reason,
                        "scenario {scenario:?}"
                    );
                    assert_eq!(
                        finding["drift"],
                        !inactive && scenario != Scenario::DnsUnavailable,
                        "scenario {scenario:?}"
                    );
                    assert_eq!(
                        findings
                            .iter()
                            .filter(|row| row["code"] == "dkim_selector_invalid")
                            .count(),
                        if scenario == Scenario::NoUsableKey {
                            3
                        } else {
                            usize::from(!inactive && scenario != Scenario::DnsUnavailable)
                        },
                        "scenario {scenario:?}",
                    );
                    if scenario == Scenario::DnsUnavailable {
                        assert_eq!(
                            report["coverage_errors"],
                            serde_json::json!(["dns_insufficient_sources"])
                        );
                    }
                }
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn staged_review_expires_at_utc_midnight_and_preserves_record_drift_across_reopen()
    -> Result<()> {
        let mode = Arc::new(AtomicU8::new(0));
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), {
            let mode = Arc::clone(&mode);
            move |request| {
                reply_with_mail(request, |owner| {
                    (owner == "_dmarc.good.test.").then(|| match mode.load(Ordering::Relaxed) {
                        0 => MailReply::Txt(
                            "v=DMARC1;p=quarantine;rua=mailto:sentinel-private@good.test",
                        ),
                        1 => MailReply::Txt(
                            "v=DMARC1;p=quarantine;t=n;rua=mailto:sentinel-private@good.test",
                        ),
                        2 => MailReply::Unavailable,
                        _ => MailReply::Txt("v=DMARC1;p=reject"),
                    })
                })
            }
        })
        .await?;
        let dir = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "database='state.sqlite'\ndns_interval_seconds=60\n[[domains]]\nname='good.test'\nsecurity.dmarc_quarantine_until='2028-02-29'\n").map_err(|_| "fixture_config")?;
        let config = Config::read(&config_path)?;
        let domain = &config.domains[0];
        let midnight = Date::from_calendar_date(2028, Month::February, 29)
            .map_err(|_| "fixture_date")?
            .midnight()
            .assume_utc();
        let before = midnight - Duration::nanoseconds(1);
        let deadline = Instant::now() + super::super::DOMAIN_BUDGET;
        let check = Check::Security;

        fixture
            .run(async {
                let targets = review_at(&fixture.client, &config.domains, before).await;
                assert_eq!(exit_status(&targets), 0);
                let json = serde_json::to_value(&targets).map_err(|_| "fixture_report")?;
                assert_eq!(
                    json[0]["dmarc_stage"],
                    serde_json::json!({
                        "target": "reject", "expires_on": "2028-02-29", "status": "active"
                    })
                );
                assert!(!json.to_string().contains("sentinel-private"));

                let store = Store::open(&config.database)?;
                let poll =
                    |now, previous| observe_at(&fixture.client, domain, deadline, previous, now);
                let seed = poll(before, None).await;
                assert!(seed.errors.is_empty() && seed.findings.is_empty());
                store
                    .record_poll(Update {
                        target: None,
                        check,
                        host: Some(&domain.name),
                        at: before.unix_timestamp(),
                        previous: None,
                        snapshot: seed.snapshot.as_ref(),
                        findings: &seed.findings,
                        errors: &seed.errors,
                    })
                    .recorded?;
                let (revision, previous) = store.snapshot::<Snapshot>(check, &domain.name)?;

                mode.store(1, Ordering::Relaxed);
                let changed = poll(before, previous.as_ref()).await;
                assert_eq!(changed.findings.len(), 1);
                assert_eq!(changed.findings[0].code, "mail_records_changed");
                assert_eq!(
                    changed.dmarc_stage.map(|s| s.status),
                    Some(DmarcStageStatus::Active)
                );
                store
                    .record_poll(Update {
                        target: None,
                        check,
                        host: Some(&domain.name),
                        at: before.unix_timestamp(),
                        previous: revision,
                        snapshot: changed.snapshot.as_ref(),
                        findings: &changed.findings,
                        errors: &changed.errors,
                    })
                    .recorded?;
                assert!(store.drift(check)?.is_some_and(|d| d.pending));
                drop(store);

                let store = Store::open(&config.database)?;
                let (_, previous) = store.snapshot::<Snapshot>(check, &domain.name)?;
                assert!(store.drift(check)?.is_some_and(|d| d.pending));
                let expired = poll(midnight, previous.as_ref()).await;
                assert_eq!(expired.findings.len(), 1);
                assert_eq!(expired.findings[0].code, "dmarc_quarantine_expired");
                assert_eq!(
                    expired.dmarc_stage.map(|s| s.status),
                    Some(DmarcStageStatus::Expired)
                );

                mode.store(2, Ordering::Relaxed);
                let unavailable = poll(before, previous.as_ref()).await;
                assert_eq!(unavailable.errors, ["dns_insufficient_sources"]);
                assert_eq!(unavailable.findings.len(), 1);
                assert!(!unavailable.findings[0].drift && unavailable.snapshot.is_none());
                assert_eq!(
                    unavailable.dmarc_stage.map(|s| s.status),
                    Some(DmarcStageStatus::Unverified)
                );

                mode.store(3, Ordering::Relaxed);
                let promoted = poll(midnight, previous.as_ref()).await;
                assert_eq!(promoted.findings.len(), 1);
                assert_eq!(promoted.findings[0].code, "mail_records_changed");
                assert_eq!(
                    promoted.dmarc_stage.map(|s| s.status),
                    Some(DmarcStageStatus::TargetMet)
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn reputation_does_not_delay_external_dmarc_authorization() -> Result<()> {
        use tokio::sync::Notify;

        let authorization_started = Arc::new(Notify::new());
        let mode = Arc::new(AtomicU8::new(0));
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), {
            let authorization_started = Arc::clone(&authorization_started);
            let mode = Arc::clone(&mode);
            move |request| {
                reply_with_mail(request, |owner| match owner {
                    "_dmarc.good.test." => Some(MailReply::Txt("v=DMARC1;p=quarantine;rua=mailto:sentinel-private@private-receiver.example")),
                    "good.test._report._dmarc.private-receiver.example." => {
                        if mode.load(Ordering::Relaxed) == 1 {
                            authorization_started.notify_one();
                        }
                        Some(MailReply::Txt("v=DMARC1"))
                    }
                    _ => None,
                })
            }
        }).await?;
        let dir = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "database='state.sqlite'\n[[domains]]\nname='good.test'\nsecurity.dmarc_quarantine_until='2028-02-29'\n")
            .map_err(|_| "fixture_config")?;
        let config = Config::read(&path)?;
        let mut domains = config.domains;
        let domain = domains.first_mut().ok_or("fixture_domain")?;
        let now = Date::from_calendar_date(2028, Month::February, 28)
            .map_err(|_| "fixture_date")?
            .midnight()
            .assume_utc();
        fixture
            .run(async {
                let baseline = observe_at(
                    &fixture.client,
                    domain,
                    Instant::now() + super::super::DOMAIN_BUDGET,
                    None,
                    now,
                )
                .await;
                assert!(baseline.errors.is_empty() && baseline.findings.is_empty());
                assert_eq!(
                    baseline.dmarc_stage.as_ref().map(|s| s.status),
                    Some(DmarcStageStatus::Active)
                );
                domain.security.quad9_reputation = true;
                mode.store(1, Ordering::Relaxed);
                // A stalled reputation check cannot complete until the authorization
                // lookup starts. The old intermediate join would never reach it.
                let pending_reputation = async {
                    authorization_started.notified().await;
                    Assessment {
                        errors: vec!["quad9_reputation_unverified"],
                        ..Assessment::default()
                    }
                };
                let reading = observe_with_reputation(
                    &fixture.client,
                    domain,
                    Instant::now() + super::super::DOMAIN_BUDGET,
                    baseline.snapshot.as_ref(),
                    now,
                    pending_reputation,
                )
                .await;
                assert_eq!(reading.errors, ["quad9_reputation_unverified"]);
                assert_eq!(reading.findings, baseline.findings);
                assert_eq!(reading.snapshot, baseline.snapshot);
                assert_eq!(
                    reading.dmarc_stage.as_ref().map(|s| s.status),
                    Some(DmarcStageStatus::Active)
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn external_authorization_distinguishes_coverage_and_confirmed_denials() -> Result<()> {
        let mode = Arc::new(AtomicU8::new(0));
        let fixture = Fixture::start(&DOH_PROVIDERS.map(|p| p.host), {
            let mode = Arc::clone(&mode);
            move |request| {
                reply_with_mail(request, |owner| match owner {
                    "_dmarc.good.test." => Some(MailReply::Txt("v=DMARC1;p=quarantine;rua=mailto:sentinel-private@private-receiver.example")),
                    "good.test._report._dmarc.private-receiver.example." => Some(match mode.load(Ordering::Relaxed) {
                        0 => MailReply::Txt("v=DMARC1;rua=mailto:sentinel-override@PRIVATE-RECEIVER.example"),
                        1 => MailReply::Unavailable,
                        2 => MailReply::Absent,
                        _ => MailReply::Txt("v=DMARC1;rua=mailto:sentinel-override@other.private-receiver.example"),
                    }),
                    _ => None,
                })
            }
        }).await?;
        let dir = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "database='state.sqlite'\ndns_interval_seconds=60\n[[domains]]\nname='good.test'\nsecurity.dmarc_quarantine_until='2028-02-29'\n").map_err(|_| "fixture_config")?;
        let config = Config::read(&config_path)?;
        let before = Date::from_calendar_date(2028, Month::February, 28)
            .map_err(|_| "fixture_date")?
            .midnight()
            .assume_utc();

        fixture
            .run(async {
                for (step, status, exit) in [
                    (0, DmarcStageStatus::Active, 0),
                    (1, DmarcStageStatus::Unverified, 2),
                    (2, DmarcStageStatus::Unmet, 1),
                    (3, DmarcStageStatus::Unmet, 1),
                ] {
                    mode.store(step, Ordering::Relaxed);
                    let targets = review_at(&fixture.client, &config.domains, before).await;
                    assert_eq!(exit_status(&targets), exit);
                    assert_eq!(
                        targets[0].dmarc_stage.as_ref().map(|s| s.status),
                        Some(status)
                    );
                    assert_eq!(
                        targets[0].coverage_errors,
                        if step == 1 {
                            vec!["dmarc_rua_authorization_unverified"]
                        } else {
                            vec![]
                        }
                    );
                    assert_eq!(
                        targets[0]
                            .findings
                            .iter()
                            .map(|finding| finding.code.as_str())
                            .collect::<Vec<_>>(),
                        if step >= 2 {
                            vec!["dmarc_rua_unauthorized"]
                        } else {
                            vec![]
                        }
                    );
                    let json = serde_json::to_string(&targets).map_err(|_| "fixture_report")?;
                    for secret in [
                        "sentinel-private",
                        "sentinel-override",
                        "private-receiver.example",
                    ] {
                        assert!(!json.contains(secret));
                    }
                }

                mode.store(1, Ordering::Relaxed);
                let previous = BTreeMap::from([("_dmarc.good.test".to_owned(), "old".to_owned())]);
                let reading = observe_at(
                    &fixture.client,
                    &config.domains[0],
                    Instant::now() + super::super::DOMAIN_BUDGET,
                    Some(&previous),
                    before,
                )
                .await;
                assert_eq!(reading.findings.len(), 1);
                assert_eq!(reading.findings[0].code, "mail_records_changed");
                assert_eq!(reading.errors, ["dmarc_rua_authorization_unverified"]);
                assert!(reading.snapshot.is_some());
                let requests = fixture.requests.lock().map_err(|_| "fixture_requests")?;
                for request in requests.iter() {
                    let packet = Message::from_vec(&request.body).map_err(|_| "fixture_dns")?;
                    let owner = packet
                        .queries
                        .first()
                        .ok_or("fixture_question")?
                        .name()
                        .to_ascii();
                    assert!(!owner.contains('*') && !owner.contains("sentinel"));
                }
                Ok(())
            })
            .await
    }
}
