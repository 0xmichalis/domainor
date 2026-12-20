use crate::dns::caa::CaaCache;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use hickory_proto::rr::rdata::CAA;
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::Instant;
use url::Url;

use crate::config::{Domain, dns_name, in_domain};
use crate::dns::Resolver;
use crate::edge::{sha256, valid_digest};
use crate::http;
use crate::input::{Result, bearer};
use crate::report::{Evidence, Finding, LookupEvidence};

const ENDPOINT: &str = "https://api.certspotter.com/v1/issuances";
// Local per-poll request and decode limits. Cert Spotter v1 requires an empty
// final page and does not specify a fixed page size. At the observed 100 rows
// per page, 11 data pages cover 1,100 rows, so this precedes the inventory cap.
const MAX_PAGES: usize = 12;
const MAX_PAGE_BYTES: usize = 768 * 1024;
// Local row ceiling of 10 times the observed page size, alongside the byte cap.
const MAX_ROWS_PER_PAGE: usize = 1_000;
// Bound the reference inventory and keep the two maps inside the 512 KiB snapshot cap.
const MAX_ISSUANCES: usize = 2_048;
const MAX_CURSOR_BYTES: usize = 512;
// Local work cap on DNS names and issuer CAA domains normalized per certificate.
const MAX_SANS: usize = 256;

const MAX_REFERENCE_AGE_SECONDS: i64 = 86_400;
const RECENT_SECONDS: i64 = 14 * 86_400;
pub const DOMAIN_BUDGET: Duration = Duration::from_secs(45);

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct State {
    cursor: Option<String>,
    unexpired: BTreeMap<String, i64>,
    // Legacy cursors need a complete, independently checked baseline on upgrade.
    #[serde(default)]
    attestations: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct Issuance {
    #[serde(default)]
    id: String,
    cert_sha256: String,
    dns_names: Vec<String>,
    not_before: String,
    not_after: String,
    issuer: Issuer,
}

#[derive(Deserialize)]
struct Issuer {
    caa_domains: Option<Vec<String>>,
}

struct Certificate {
    not_before: i64,
    not_after: i64,
    names: BTreeSet<(String, bool)>,
    issuer: Option<BTreeSet<String>>,
    digest: String,
    incomplete: Option<&'static str>,
}

pub struct Observation {
    pub next: Option<State>,
    pub findings: Vec<Finding>,
    pub error: Option<&'static str>,
}

struct Api<'a> {
    client: &'a Client,
    token: Option<HeaderValue>,
    deadline: Instant,
}

impl State {
    pub fn has_baseline(&self) -> bool {
        self.attestations.is_some()
    }

    pub fn validate(&self) -> Result<()> {
        if self
            .cursor
            .as_ref()
            .is_some_and(|value| !valid_cursor(value))
            || self.unexpired.len() > MAX_ISSUANCES
            || self.unexpired.keys().any(|key| !valid_digest(key))
            || self.attestations.as_ref().is_some_and(|claims| {
                claims.len() != self.unexpired.len()
                    || claims.iter().any(|(key, value)| {
                        !self.unexpired.contains_key(key) || !valid_digest(value)
                    })
            })
            || (self.cursor.is_none() && !self.unexpired.is_empty())
        {
            return Err("invalid_ct_state");
        }
        Ok(())
    }
}

pub async fn observe(
    client: &Client,
    domain: &Domain,
    previous: Option<State>,
    now: i64,
    deadline: Instant,
) -> Observation {
    match bearer("CERT_SPOTTER_TOKEN") {
        Ok(token) => {
            observe_with(
                Api {
                    client,
                    token,
                    deadline,
                },
                domain,
                previous,
                now,
            )
            .await
        }
        Err(code) => Observation {
            next: None,
            findings: Vec::new(),
            error: Some(code),
        },
    }
}

async fn observe_with(
    api: Api<'_>,
    domain: &Domain,
    previous: Option<State>,
    now: i64,
) -> Observation {
    let previous = previous.filter(State::has_baseline);
    let initial = previous.is_none();
    let mut state = previous.unwrap_or_default();
    let start_cursor = state.cursor.clone();
    state.unexpired.retain(|_, expiry| *expiry > now);
    state
        .attestations
        .get_or_insert_with(BTreeMap::new)
        .retain(|key, _| state.unexpired.contains_key(key));
    let mut findings = Vec::new();
    let mut refreshed = false;
    let result = async {
        let reference = load_reference(&api, domain, now).await?;
        scan(
            &api,
            domain,
            &mut state,
            &reference,
            &mut findings,
            now,
            initial,
        )
        .await?;
        if !initial {
            refreshed = revalidate(&api, domain, &mut state, &reference, &mut findings, now).await;
        }
        let observed = state.attestations.as_ref().ok_or("invalid_ct_state")?;
        if observed != &reference {
            let different = reference
                .iter()
                .filter(|(fingerprint, claims)| observed.get(*fingerprint) != Some(*claims))
                .map(|(fingerprint, _)| fingerprint);
            let missing = observed
                .keys()
                .filter(|fingerprint| !reference.contains_key(*fingerprint));
            for fingerprint in different.chain(missing) {
                let mut finding = Finding::new("ct_unconfirmed_certificate", 1, false);
                finding.certificate = Some(fingerprint.clone());
                findings.push(finding);
            }
            return Err("ct_sources_disagree");
        }
        if initial {
            findings.push(Finding::new(
                "ct_baseline_unexpired",
                state.unexpired.len(),
                false,
            ));
        }
        Ok(())
    }
    .await;
    debug_assert!(state.validate().is_ok());
    match result {
        Ok(()) => {
            let error = state
                .unexpired
                .is_empty()
                .then_some("ct_no_unexpired_coverage");
            Observation {
                next: error.is_none().then_some(state),
                findings,
                error,
            }
        }
        Err(code) => {
            findings
                .retain(|finding| finding.drift || finding.code == "ct_unconfirmed_certificate");
            if initial {
                for finding in &mut findings {
                    finding.drift = false;
                }
            }
            Observation {
                next: (!initial && (state.cursor != start_cursor || refreshed)).then_some(state),
                findings,
                error: Some(code),
            }
        }
    }
}

#[derive(Deserialize)]
struct ReferenceInventory {
    domain: String,
    observed_at: String,
    issuances: Vec<Issuance>,
}

async fn load_reference(
    api: &Api<'_>,
    domain: &Domain,
    now: i64,
) -> Result<BTreeMap<String, String>> {
    let reference = domain.ct_reference.as_ref().ok_or("ct_reference_missing")?;
    let bytes = http::reference(api.client, reference, MAX_PAGE_BYTES, api.deadline)
        .await
        .map_err(|_| "ct_reference_unavailable")?;
    let inventory: ReferenceInventory = serde_json::from_value(crate::strict_json::parse(&bytes)?)
        .map_err(|_| "ct_reference_invalid")?;
    let observed = OffsetDateTime::parse(&inventory.observed_at, &Rfc3339)
        .map_err(|_| "ct_reference_invalid")?
        .unix_timestamp();
    if !(0..MAX_REFERENCE_AGE_SECONDS).contains(&now.saturating_sub(observed)) {
        return Err("ct_reference_stale");
    }
    if dns_name(&inventory.domain, false)? != domain.name
        || inventory.issuances.len() > MAX_ISSUANCES
    {
        return Err("ct_reference_invalid");
    }
    let mut inventory_map = BTreeMap::new();
    for item in inventory.issuances {
        let certificate = validate_issuance(&item, &domain.name)?;
        if certificate.not_after > now
            && inventory_map
                .insert(item.cert_sha256, certificate.digest)
                .is_some()
        {
            return Err("ct_reference_duplicate");
        }
    }
    Ok(inventory_map)
}

async fn scan(
    api: &Api<'_>,
    domain: &Domain,
    state: &mut State,
    reference: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
    now: i64,
    initial: bool,
) -> Result<()> {
    let attestations = state.attestations.as_mut().ok_or("invalid_ct_state")?;
    let mut pages = Pages::new(state.cursor.as_deref());
    let mut cache = CaaCache::new(Resolver::new(api.client, api.deadline));
    for _ in 0..MAX_PAGES {
        let page = pages.get(api, domain).await?;
        if page.is_empty() {
            return Ok(());
        }
        for item in page {
            pages.advance(&item.id, api.deadline)?;
            let certificate = validate_issuance(&item, &domain.name)?;
            let Certificate {
                not_before,
                not_after,
                ..
            } = certificate;
            if not_after <= now {
                // Cert Spotter enumerates unexpired issuances. An expired row cannot be corroborated.
                return Err("ct_expired_row");
            }
            if reference.get(&item.cert_sha256) != Some(&certificate.digest) {
                record(findings, "ct_unconfirmed_certificate", &item, false);
                return Err("ct_sources_disagree");
            }
            let newly_seen = !state.unexpired.contains_key(&item.cert_sha256);
            if state.unexpired.len() == MAX_ISSUANCES && newly_seen {
                return Err("ct_issuance_limit");
            }
            if attestations.get(&item.cert_sha256) != Some(&certificate.digest) {
                assess(
                    &mut cache,
                    domain,
                    &item,
                    &certificate,
                    findings,
                    api.deadline,
                )
                .await;
            }
            if newly_seen && (!initial || not_before >= now.saturating_sub(RECENT_SECONDS)) {
                record(
                    findings,
                    if initial {
                        "ct_recent_certificate"
                    } else {
                        "ct_new_certificate"
                    },
                    &item,
                    !initial,
                );
            }
            // Move the cursor and the two inventory maps together, after confirmation.
            attestations.insert(item.cert_sha256.clone(), certificate.digest);
            state.unexpired.insert(item.cert_sha256, not_after);
            state.cursor = Some(item.id);
        }
    }
    Err("ct_page_limit")
}

// A fresh domain listing does not change the durable incremental cursor. It
// can only replace claims for previously corroborated fingerprints, and only
// when the fresh primary row agrees with the current independent inventory.
async fn revalidate(
    api: &Api<'_>,
    domain: &Domain,
    state: &mut State,
    reference: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
    now: i64,
) -> bool {
    let Some(attestations) = state.attestations.as_mut() else {
        return false;
    };
    let mut targets: BTreeSet<_> = attestations
        .iter()
        .filter_map(|(fingerprint, stored)| {
            reference
                .get(fingerprint)
                .filter(|fresh| *fresh != stored)
                .map(|_| fingerprint.clone())
        })
        .collect();
    if targets.is_empty() {
        return false;
    }

    // Reuse the wall-clock deadline, plus at most one extra listing's existing
    // request, response size, pagination and cursor-progress limits.
    let mut pages = Pages::new(None);
    let mut cache = CaaCache::new(Resolver::new(api.client, api.deadline));
    let mut refreshed = false;
    'scan: for _ in 0..MAX_PAGES {
        let Ok(page) = pages.get(api, domain).await else {
            break;
        };
        if page.is_empty() {
            break;
        }
        for item in page {
            if pages.advance(&item.id, api.deadline).is_err() {
                break 'scan;
            }
            if !targets.contains(&item.cert_sha256) {
                continue;
            }
            let Ok(certificate) = validate_issuance(&item, &domain.name) else {
                continue;
            };
            if certificate.not_after <= now
                || reference.get(&item.cert_sha256) != Some(&certificate.digest)
            {
                continue;
            }
            assess(
                &mut cache,
                domain,
                &item,
                &certificate,
                findings,
                api.deadline,
            )
            .await;
            targets.remove(&item.cert_sha256);
            state
                .unexpired
                .insert(item.cert_sha256.clone(), certificate.not_after);
            attestations.insert(item.cert_sha256, certificate.digest);
            refreshed = true;
            if targets.is_empty() {
                break 'scan;
            }
        }
    }
    refreshed
}

struct Pages {
    after: Option<String>,
    seen: BTreeSet<String>,
}

impl Pages {
    fn new(after: Option<&str>) -> Self {
        Self {
            after: after.map(str::to_owned),
            seen: after.into_iter().map(str::to_owned).collect(),
        }
    }

    async fn get(&self, api: &Api<'_>, domain: &Domain) -> Result<Vec<Issuance>> {
        let mut url = Url::parse(ENDPOINT).map_err(|_| "ct_endpoint_invalid")?;
        url.query_pairs_mut()
            .append_pair("domain", &domain.name)
            .append_pair("include_subdomains", "true")
            .append_pair("expand", "dns_names")
            .append_pair("expand", "issuer")
            .append_pair("expand", "issuer.caa_domains");
        if let Some(after) = &self.after {
            url.query_pairs_mut().append_pair("after", after);
        }
        let mut request = api.client.get(url);
        if let Some(token) = &api.token {
            request = request.header(AUTHORIZATION, token);
        }
        let response = http::read(request, MAX_PAGE_BYTES, api.deadline, false).await?;
        decode_page(&response.bytes)
    }

    fn advance(&mut self, id: &str, deadline: Instant) -> Result<()> {
        if Instant::now() >= deadline {
            return Err("deadline_exceeded");
        }
        if !valid_cursor(id) {
            return Err("ct_invalid_cursor");
        }
        // Count any starting cursor among the at most 2,049 stored IDs.
        if self.seen.len() > MAX_ISSUANCES || !self.seen.insert(id.to_owned()) {
            return Err("ct_cursor_did_not_progress");
        }
        self.after = Some(id.to_owned());
        Ok(())
    }
}

fn decode_page(bytes: &[u8]) -> Result<Vec<Issuance>> {
    let page: Vec<Issuance> =
        serde_json::from_value(crate::strict_json::parse(bytes)?).map_err(|_| "ct_invalid_page")?;
    if page.len() > MAX_ROWS_PER_PAGE {
        return Err("ct_page_item_limit");
    }
    Ok(page)
}

fn valid_cursor(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_CURSOR_BYTES && !value.chars().any(char::is_control)
}

fn validate_issuance(item: &Issuance, apex: &str) -> Result<Certificate> {
    if !valid_digest(&item.cert_sha256) {
        return Err("ct_invalid_issuance");
    }
    let not_before = OffsetDateTime::parse(&item.not_before, &Rfc3339)
        .map_err(|_| "ct_invalid_issuance_date")?
        .unix_timestamp();
    let not_after = OffsetDateTime::parse(&item.not_after, &Rfc3339)
        .map_err(|_| "ct_invalid_issuance_date")?
        .unix_timestamp();
    if not_before >= not_after {
        return Err("ct_invalid_issuance_date");
    }
    let names = certificate_names(&item.dns_names, apex);
    let issuer = issuer_names(&item.issuer);
    let unsupported = names
        .as_ref()
        .err()
        .copied()
        .or_else(|| issuer.as_ref().err().copied());
    let (names, rejected_name) = names.unwrap_or_default();
    let issuer = issuer.unwrap_or_default();
    let bytes = if unsupported.is_some() {
        // Bind all names for rows without a legacy digest. Normalize spelling
        // even for names that cannot be used in a DNS lookup.
        let names = sorted_spellings(&item.dns_names);
        let issuers = item.issuer.caa_domains.as_deref().map(sorted_spellings);
        serde_json::to_vec(&(not_before, not_after, names, issuers, "unsupported"))
    } else {
        // Keep existing attestations valid, including rows with both an
        // accepted name and a rejected name.
        serde_json::to_vec(&(not_before, not_after, &names, &issuer))
    }
    .map_err(|_| "ct_claim_encoding")?;
    Ok(Certificate {
        not_before,
        not_after,
        names,
        issuer,
        digest: sha256(&bytes),
        incomplete: unsupported.or(rejected_name.then_some("ct_invalid_san")),
    })
}

fn normalized_spelling(name: &str) -> String {
    name.trim_suffix('.').to_ascii_lowercase()
}

fn sorted_spellings(names: &[String]) -> Vec<String> {
    let mut names: Vec<_> = names.iter().map(|name| normalized_spelling(name)).collect();
    names.sort_unstable();
    names
}

fn certificate_names(raw_names: &[String], apex: &str) -> Result<(BTreeSet<(String, bool)>, bool)> {
    if raw_names.len() > MAX_SANS {
        return Err("ct_san_limit");
    }
    let mut names = BTreeSet::new();
    let mut rejected = false;
    for raw in raw_names {
        let base = raw.strip_prefix("*.");
        let raw = base.unwrap_or(raw);
        match dns_name(raw, false) {
            Ok(name) if in_domain(&name, apex) => {
                names.insert((name, base.is_some()));
            }
            Err(_) if in_domain(&normalized_spelling(raw), apex) => {
                rejected = true;
            }
            _ => {}
        }
    }
    if names.is_empty() {
        return Err(if rejected {
            "ct_invalid_san"
        } else {
            "ct_issuance_outside_domain"
        });
    }
    Ok((names, rejected))
}

fn record<'a>(
    findings: &'a mut Vec<Finding>,
    code: &str,
    item: &Issuance,
    drift: bool,
) -> &'a mut Finding {
    if let Some(index) = findings.iter().position(|finding| {
        finding.code == code && finding.certificate.as_deref() == Some(&item.cert_sha256)
    }) {
        findings[index].added_count();
        return &mut findings[index];
    }
    let mut finding = Finding::new(code, 1, drift);
    finding.certificate = Some(item.cert_sha256.clone());
    findings.push(finding);
    let index = findings.len() - 1;
    &mut findings[index]
}

fn issuer_names(issuer: &Issuer) -> Result<Option<BTreeSet<String>>> {
    issuer
        .caa_domains
        .as_ref()
        .map(|domains| {
            if domains.len() > MAX_SANS {
                return Err("ct_issuer_caa_domain_limit");
            }
            domains
                .iter()
                .map(|domain| dns_name(domain, false).map_err(|_| "ct_invalid_issuer_caa_domain"))
                .collect::<Result<BTreeSet<_>>>()
        })
        .transpose()
}

async fn assess(
    cache: &mut CaaCache<'_>,
    domain: &Domain,
    item: &Issuance,
    certificate: &Certificate,
    findings: &mut Vec<Finding>,
    deadline: Instant,
) {
    for (name, wildcard) in &certificate.names {
        if *wildcard && !domain.allowed_wildcards.contains(name) {
            record(findings, "ct_unexpected_wildcard", item, true);
        }
    }
    let mut incomplete = certificate
        .incomplete
        .map(|reason| (domain.name.as_str(), reason, None));
    for (name, wildcard) in &certificate.names {
        if Instant::now() >= deadline {
            incomplete.get_or_insert((name, "deadline_exceeded", None));
            break;
        }
        let policy = match cache.effective(name).await {
            Ok(policy) => policy,
            Err(failure) => {
                incomplete.get_or_insert((name, failure.code, Some(failure.evidence)));
                continue;
            }
        };
        match issuer_allowed(policy.records, *wildcard, certificate.issuer.as_ref()) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(code) => {
                incomplete.get_or_insert((name, code, None));
                continue;
            }
        }
        let finding = record(findings, "ct_caa_mismatch", item, true);
        let critical = policy.records.iter().any(unknown_critical);
        let tag = caa_issuer_tag(policy.records, *wildcard);
        for row in policy.records.iter().filter(|row| {
            if critical {
                unknown_critical(row)
            } else {
                row.tag.eq_ignore_ascii_case(tag)
            }
        }) {
            finding.add_detail(policy.evidence(name, Some(row)));
        }
    }
    if let Some((owner, reason, lookup)) = incomplete {
        let finding = record(findings, "ct_assessment_incomplete", item, true);
        finding.add_detail(Evidence::Lookup(assessment_evidence(owner, reason)));
        if let Some(evidence) = lookup {
            finding.add_detail(Evidence::Lookup(*evidence));
        }
    }
}

fn assessment_evidence(owner: &str, reason: &str) -> LookupEvidence {
    LookupEvidence {
        owner: owner.to_owned(),
        record_type: "CAA".to_owned(),
        outcome: reason.to_owned(),
        selector: None,
        terminal: None,
        authority_zone: None,
        aliases: Vec::new(),
        aliases_omitted: None,
        sources: Vec::new(),
    }
}

fn unknown_critical(record: &CAA) -> bool {
    record.issuer_critical
        && !["issue", "issuewild", "iodef"]
            .iter()
            .any(|tag| record.tag.eq_ignore_ascii_case(tag))
}

fn caa_issuer_tag(caa: &[CAA], wildcard: bool) -> &'static str {
    if wildcard
        && caa
            .iter()
            .any(|record| record.tag.eq_ignore_ascii_case("issuewild"))
    {
        "issuewild"
    } else {
        "issue"
    }
}

fn issuer_allowed(caa: &[CAA], wildcard: bool, issuer: Option<&BTreeSet<String>>) -> Result<bool> {
    if caa.iter().any(unknown_critical) {
        return Ok(false);
    }
    let tag = caa_issuer_tag(caa, wildcard);
    let mut relevant = caa
        .iter()
        .filter(|record| record.tag.eq_ignore_ascii_case(tag))
        .peekable();
    if relevant.peek().is_none() {
        return Ok(true);
    }
    let domains: BTreeSet<_> = relevant
        .filter_map(|record| {
            // RFC 8659 treats an invalid property value like an empty issuer name.
            let (issuer, _) = record.value_as_issue().ok()?;
            let issuer = issuer?.to_ascii();
            dns_name(&issuer, false).ok()
        })
        .collect();
    if domains.is_empty() {
        return Ok(false);
    }
    let issuer = issuer
        .filter(|names| !names.is_empty())
        .ok_or("ct_issuer_caa_unknown")?;
    Ok(!domains.is_disjoint(issuer))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use crate::dns;
    use hickory_proto::op::{Message, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::{CNAME, SOA};
    use hickory_proto::rr::{RData, Record, RecordType};
    use serde_json::json;

    use super::*;
    use crate::test_http::{Fixture, Request};

    #[test]
    fn caa_wildcard_fallback_and_explicit_deny() -> Result<()> {
        let ca = dns::name("issuer.test")?;
        let issuer = BTreeSet::from(["issuer.test".to_owned()]);
        let allowed = CAA::new_issue(false, Some(ca), Vec::new());
        let deny = CAA::new_issuewild(false, None, Vec::new());
        assert_eq!(
            issuer_allowed(std::slice::from_ref(&allowed), true, Some(&issuer)),
            Ok(true)
        );
        assert_eq!(
            issuer_allowed(&[allowed.clone(), deny.clone()], true, Some(&issuer)),
            Ok(false)
        );
        assert_eq!(
            issuer_allowed(&[allowed.clone(), deny.clone()], false, Some(&issuer)),
            Ok(true)
        );
        assert_eq!(issuer_allowed(&[deny], true, None), Ok(false));
        assert_eq!(
            issuer_allowed(&[allowed], false, None),
            Err("ct_issuer_caa_unknown")
        );
        Ok(())
    }

    #[test]
    fn opaque_cursor_and_scope() {
        assert!(valid_cursor(&"a? /".repeat(128)));
        assert!(!valid_cursor(&"a? /".repeat(129)));
        assert!(!valid_cursor("secret\n"));
        assert!(!in_domain("notexample.test", "example.test"));
    }

    #[test]
    fn ct_rejected_names_outside_the_domain_do_not_make_assessment_incomplete() -> Result<()> {
        let outside = format!("{}notexample.test", "a.".repeat(31));
        assert!(dns_name(&outside, false).is_err());
        let names = vec!["example.test".to_owned(), outside];
        let (accepted, rejected) = certificate_names(&names, "example.test")?;
        assert_eq!(
            accepted,
            BTreeSet::from([("example.test".to_owned(), false)])
        );
        assert!(!rejected);
        Ok(())
    }

    const NOW: i64 = 1_796_774_400;
    const OBSERVED_AT: &str = "2026-12-09T00:00:00Z";

    pub(crate) fn issuance(index: usize, names: &[&str]) -> serde_json::Value {
        json!({
            "id": format!("c{index}"), "cert_sha256": format!("{index:064x}"), "dns_names": names,
            "not_before": "2026-12-01T00:00:00Z", "not_after": "2027-03-01T00:00:00Z",
            "issuer": { "caa_domains": ["issuer.test"] },
        })
    }

    pub(crate) fn domain() -> Domain {
        Domain {
            name: "example.test".to_owned(),
            rdap_base: None,
            rdap_approval: None,
            security: Default::default(),
            evidence_sources: Default::default(),
            ct_reference: Some(crate::config::Reference::Url(
                "https://independent.test/inventory".to_owned(),
            )),
            dns: false,
            ct: true,
            txt_names: Vec::new(),
            subdomains: Vec::new(),
            allowed_wildcards: BTreeSet::new(),
        }
    }

    fn api(fixture: &Fixture) -> Api<'_> {
        Api {
            client: &fixture.client,
            token: Some(HeaderValue::from_static("Bearer private-sentinel")),
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }

    pub(crate) fn after(request: &Request) -> Result<Option<String>> {
        let url = Url::parse(&format!("https://api.certspotter.com{}", request.target))
            .map_err(|_| "ct_fixture_query")?;
        assert!(
            url.query_pairs()
                .any(|(key, value)| key == "expand" && value == "issuer.caa_domains")
        );
        Ok(url
            .query_pairs()
            .find(|(key, _)| key == "after")
            .map(|(_, value)| value.into_owned()))
    }

    pub(crate) async fn ct_fixture(
        observed_at: impl Into<String>,
        inventory: impl Fn() -> Vec<serde_json::Value> + Send + Sync + 'static,
        page: impl Fn(Option<&str>) -> Result<Vec<serde_json::Value>> + Send + Sync + 'static,
        caa: impl Fn(&Request) -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Result<Fixture> {
        let observed_at = observed_at.into();
        Fixture::start(
            &["api.certspotter.com", "dns.google", "dns10.quad9.net", "cloudflare-dns.com", "independent.test"],
            move |request| {
                let body = match request.host.as_str() {
                    "api.certspotter.com" => json!(page(after(request)?.as_deref())?),
                    "independent.test" => {
                        assert!(request.authorization.is_none());
                        json!({"domain":"example.test","observed_at":observed_at,"issuances":inventory()})
                    }
                    _ => return caa(request),
                };
                Ok(Request::response("200 OK", "", body.to_string().as_bytes()))
            },
        ).await
    }

    async fn assessment_fixture(faulty: serde_json::Value) -> Result<Fixture> {
        let rows = [faulty, issuance(2, &["example.test"])];
        let reference = rows.clone();
        ct_fixture(
            OBSERVED_AT,
            move || reference.to_vec(),
            move |cursor| match cursor {
                None => Ok(rows.to_vec()),
                Some("c2") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await
    }

    pub(crate) fn assert_unassessed(
        findings: &[Finding],
        index: usize,
        reason: &str,
    ) -> Result<()> {
        let matching: Vec<_> = findings
            .iter()
            .filter(|finding| finding.code == "ct_assessment_incomplete")
            .collect();
        assert_eq!(matching.len(), 1);
        let finding = matching[0];
        assert_eq!(
            finding.certificate.as_deref(),
            Some(format!("{index:064x}").as_str())
        );
        assert!(finding.drift);
        assert_eq!(finding.count, 1);
        let encoded = serde_json::to_value(finding).map_err(|_| "fixture_finding")?;
        assert_eq!(encoded["details"][0]["outcome"], reason);
        Ok(())
    }

    #[tokio::test]
    async fn ct_excess_sans_are_latched_and_do_not_block_the_next_row() -> Result<()> {
        for count in [MAX_SANS, MAX_SANS + 1] {
            let fixture = assessment_fixture(issuance(1, &vec!["example.test"; count])).await?;
            let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
            assert_eq!(reading.error, None);
            if count == MAX_SANS {
                assert!(reading.findings.iter().all(|finding| !finding.drift));
            } else {
                assert_unassessed(&reading.findings, 1, "ct_san_limit")?;
            }
            let state = reading.next.ok_or("fixture_no_snapshot")?;
            assert_eq!(state.cursor.as_deref(), Some("c2"));
            assert_eq!(state.unexpired.len(), 2);
            state.validate()?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn ct_oversized_claims_agree_on_equivalent_san_and_issuer_spellings() -> Result<()> {
        let mut listed = issuance(1, &vec!["WWW.example.test."; MAX_SANS + 1]);
        listed["issuer"]["caa_domains"] = json!(["ISSUER.test."]);
        let reference = issuance(1, &vec!["www.example.test"; MAX_SANS + 1]);
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || vec![reference.clone()],
            move |cursor| match cursor {
                None => Ok(vec![listed.clone()]),
                Some("c1") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(reading.error, None);
        assert_unassessed(&reading.findings, 1, "ct_san_limit")?;
        assert_eq!(
            reading.next.ok_or("fixture_no_snapshot")?.cursor.as_deref(),
            Some("c1")
        );
        Ok(())
    }

    #[tokio::test]
    async fn ct_rejected_in_domain_name_alone_is_latched_and_does_not_block_the_next_row()
    -> Result<()> {
        let invalid = format!("{}ExAmPlE.TeSt.", "a.".repeat(31));
        assert_eq!(dns_name(&invalid, false), Err("invalid_dns_name"));
        let fixture = assessment_fixture(issuance(1, &[&invalid])).await?;
        let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(reading.error, None);
        assert_unassessed(&reading.findings, 1, "ct_invalid_san")?;
        let state = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(state.cursor.as_deref(), Some("c2"));
        assert_eq!(state.unexpired.len(), 2);
        state.validate()
    }

    #[tokio::test]
    async fn ct_rejected_name_with_an_accepted_name_is_latched_without_changing_the_claim()
    -> Result<()> {
        let invalid = format!("{}example.test", "a.".repeat(31));
        let fixture = assessment_fixture(issuance(1, &["example.test", &invalid])).await?;
        let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(reading.error, None);
        let state = reading.next.ok_or("fixture_no_snapshot")?;
        let claims = state.attestations.ok_or("fixture_claims_missing")?;
        assert_eq!(
            claims.get(&format!("{:064x}", 1)).map(String::as_str),
            Some("147c60afbb7ebc194148f6bcc5c8b6206124174e8e468067712a99e65e26cb9c")
        );
        assert_unassessed(&reading.findings, 1, "ct_invalid_san")
    }

    #[tokio::test]
    async fn ct_unsupported_rows_still_require_agreement_about_their_claims() -> Result<()> {
        let row = issuance(1, &["outside.test"]);
        let agreed = assessment_fixture(row.clone()).await?;
        let reading = observe_with(api(&agreed), &domain(), None, NOW).await;
        assert_eq!(reading.error, None);
        assert_unassessed(&reading.findings, 1, "ct_issuance_outside_domain")?;

        let disagreed = ct_fixture(
            OBSERVED_AT,
            || vec![issuance(1, &["different.test"])],
            move |cursor| match cursor {
                None => Ok(vec![row.clone()]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let reading = observe_with(api(&disagreed), &domain(), None, NOW).await;
        assert_eq!(reading.error, Some("ct_sources_disagree"));
        assert!(reading.next.is_none());
        assert_eq!(reading.findings.len(), 1);
        assert!(has_finding(
            &reading.findings,
            "ct_unconfirmed_certificate",
            1,
            false
        ));
        Ok(())
    }

    #[tokio::test]
    async fn ct_invalid_or_excess_issuer_names_are_latched() -> Result<()> {
        for (raw_names, reason) in [
            (vec!["issuer.test"; MAX_SANS], None),
            (
                vec!["issuer.test"; MAX_SANS + 1],
                Some("ct_issuer_caa_domain_limit"),
            ),
            (vec!["?"], Some("ct_invalid_issuer_caa_domain")),
        ] {
            let mut row = issuance(1, &["example.test"]);
            row["issuer"]["caa_domains"] = json!(raw_names);
            let fixture = assessment_fixture(row).await?;
            let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
            assert_eq!(reading.error, None);
            if let Some(reason) = reason {
                assert_unassessed(&reading.findings, 1, reason)?;
            } else {
                assert!(reading.findings.iter().all(|finding| !finding.drift));
            }
            let state = reading.next.ok_or("fixture_no_snapshot")?;
            assert_eq!(state.cursor.as_deref(), Some("c2"));
            state.validate()?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn ct_legacy_cursor_is_replaced_only_after_a_complete_baseline() -> Result<()> {
        let mut row = issuance(1, &["www.example.test"]);
        row["id"] = json!("old?opaque & cursor");
        let reference = row.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || vec![reference.clone()],
            move |cursor| match cursor {
                None => Ok(vec![row.clone()]),
                Some("old?opaque & cursor") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let legacy: State = serde_json::from_value(json!({"cursor":"unverified","unexpired":{}}))
            .map_err(|_| "fixture_legacy_state")?;
        let reading = observe_with(api(&fixture), &domain(), Some(legacy), NOW).await;
        assert_eq!(reading.error, None);
        let state = reading.next.ok_or("fixture_no_snapshot")?;
        assert!(state.has_baseline());
        assert_eq!(state.cursor.as_deref(), Some("old?opaque & cursor"));
        assert_eq!(
            reading
                .findings
                .iter()
                .find(|finding| finding.code == "ct_baseline_unexpired")
                .map(|finding| finding.count),
            Some(1)
        );
        assert!(
            reading
                .findings
                .iter()
                .any(|finding| finding.code == "ct_recent_certificate")
        );
        Ok(())
    }

    #[tokio::test]
    async fn ct_empty_page_checks_the_whole_inventory_and_reports_missing_coverage() -> Result<()> {
        let inventory = Arc::new(AtomicU8::new(1));
        let upstream = inventory.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || match upstream.load(Ordering::Relaxed) {
                0 => vec![],
                1 => vec![issuance(1, &["example.test"])],
                _ => vec![issuance(2, &["example.test"])],
            },
            |cursor| match cursor {
                None | Some("c1") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let initial = state_through(1)?;
        let reading = observe_with(
            api(&fixture),
            &domain(),
            Some(initial.clone()),
            NOW + 86_400,
        )
        .await;
        assert_eq!(reading.error, Some("ct_reference_stale"));
        assert!(reading.next.is_none());
        inventory.store(2, Ordering::Relaxed);
        let reading = observe_with(api(&fixture), &domain(), Some(initial), NOW).await;
        assert_eq!(reading.error, Some("ct_sources_disagree"));
        assert!(reading.next.is_none());
        assert_eq!(reading.findings.len(), 2);
        for index in [1, 2] {
            assert!(has_finding(
                &reading.findings,
                "ct_unconfirmed_certificate",
                index,
                false
            ));
        }
        inventory.store(0, Ordering::Relaxed);
        let empty = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(empty.error, Some("ct_no_unexpired_coverage"));
        assert_eq!(empty.findings.first().map(|entry| entry.count), Some(0));
        assert!(empty.next.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn ct_stale_claims_require_fresh_primary_agreement_and_recover_without_relisting()
    -> Result<()> {
        let mut original = issuance(1, &["example.test"]);
        original["issuer"] = json!({});
        let expires = OffsetDateTime::from_unix_timestamp(NOW + 60)
            .map_err(|_| "fixture_date")?
            .format(&Rfc3339)
            .map_err(|_| "fixture_date")?;
        original["not_after"] = json!(expires);
        let mut updated = original.clone();
        updated["issuer"]["caa_domains"] = json!(["issuer.test"]);
        let new = issuance(2, &["example.test"]);
        let primary_updated = updated.clone();
        let convergence = Arc::new(AtomicBool::new(false));
        let replay = convergence.clone();
        let reference_old = original.clone();
        let reference_new = new.clone();
        let changed = Arc::new(AtomicBool::new(false));
        let upstream = changed.clone();
        let pages = changed.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || {
                if upstream.load(Ordering::Relaxed) {
                    vec![updated.clone(), reference_new.clone()]
                } else {
                    vec![reference_old.clone()]
                }
            },
            move |cursor| match cursor {
                None if replay.load(Ordering::Relaxed) => Ok(vec![primary_updated.clone()]),
                None => Ok(vec![original.clone()]),
                Some("c1") if pages.load(Ordering::Relaxed) => Ok(vec![new.clone()]),
                Some("c1" | "c2") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let started = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(started.error, None);
        assert_unassessed(&started.findings, 1, "ct_issuer_caa_unknown")?;
        let baseline = started.next.ok_or("fixture_no_snapshot")?;

        changed.store(true, Ordering::Relaxed);
        let progressed = observe_with(api(&fixture), &domain(), Some(baseline), NOW).await;
        assert_eq!(progressed.error, Some("ct_sources_disagree"));
        assert!(has_finding(
            &progressed.findings,
            "ct_unconfirmed_certificate",
            1,
            false
        ));
        assert!(has_finding(
            &progressed.findings,
            "ct_new_certificate",
            2,
            true
        ));
        let partial = progressed.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(partial.cursor.as_deref(), Some("c2"));
        let repeated = observe_with(api(&fixture), &domain(), Some(partial.clone()), NOW).await;
        assert_eq!(repeated.error, Some("ct_sources_disagree"));
        assert_eq!(repeated.findings.len(), 1);
        assert!(has_finding(
            &repeated.findings,
            "ct_unconfirmed_certificate",
            1,
            false
        ));
        assert!(repeated.next.is_none());

        // The incremental cursor remains c2 even as the fresh listing updates c1.
        convergence.store(true, Ordering::Relaxed);
        let recovered = observe_with(api(&fixture), &domain(), Some(partial.clone()), NOW).await;
        assert_eq!(recovered.error, None);
        assert!(recovered.findings.is_empty());
        let refreshed = recovered.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(refreshed.cursor.as_deref(), Some("c2"));
        assert_ne!(refreshed.attestations, partial.attestations);
        let restarted: State =
            serde_json::from_slice(&serde_json::to_vec(&refreshed).map_err(|_| "fixture_state")?)
                .map_err(|_| "fixture_state")?;
        let next_poll = observe_with(api(&fixture), &domain(), Some(restarted), NOW).await;
        assert_eq!(next_poll.error, None);
        assert!(next_poll.findings.is_empty());

        convergence.store(false, Ordering::Relaxed);
        let expired = observe_with(api(&fixture), &domain(), Some(partial), NOW + 60).await;
        assert_eq!(expired.error, None);
        assert!(expired.findings.is_empty());
        assert_eq!(
            expired.next.ok_or("fixture_no_snapshot")?.unexpired.len(),
            1
        );
        Ok(())
    }

    #[tokio::test]
    async fn ct_revalidation_does_not_change_claims_after_deadline() -> Result<()> {
        let baseline = state_through(1)?;
        let mut state = baseline.clone();
        let fingerprint = format!("{:064x}", 1);
        let reference = BTreeMap::from([(fingerprint, "d".repeat(64))]);
        let fixture = ct_fixture(
            OBSERVED_AT,
            Vec::new,
            |_| Err("fixture_unexpected_revalidation_request"),
            |_| Err("fixture_unexpected_dns_request"),
        )
        .await?;
        let mut request = api(&fixture);
        request.deadline = Instant::now();
        let mut findings = Vec::new();
        assert!(
            !revalidate(
                &request,
                &domain(),
                &mut state,
                &reference,
                &mut findings,
                NOW
            )
            .await
        );
        assert!(
            fixture
                .requests
                .lock()
                .map_err(|_| "fixture_requests")?
                .is_empty()
        );
        assert_eq!(state.attestations, baseline.attestations);
        assert_eq!(state.unexpired, baseline.unexpired);
        assert_eq!(state.cursor, baseline.cursor);
        assert!(findings.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn ct_protocol_failures_keep_only_the_confirmed_prefix() -> Result<()> {
        for (bad_row, code) in [
            (
                {
                    let mut row = issuance(3, &["example.test"]);
                    row["id"] = json!("");
                    row
                },
                "ct_invalid_cursor",
            ),
            (
                {
                    let mut row = issuance(3, &["example.test"]);
                    row["id"] = json!("c2");
                    row
                },
                "ct_cursor_did_not_progress",
            ),
            (
                {
                    let mut row = issuance(3, &["example.test"]);
                    row["not_before"] = json!("invalid");
                    row
                },
                "ct_invalid_issuance_date",
            ),
            (
                {
                    let mut row = issuance(3, &["example.test"]);
                    row["not_after"] = json!("2026-12-02T00:00:00Z");
                    row
                },
                "ct_expired_row",
            ),
        ] {
            let fixture = ct_fixture(
                OBSERVED_AT,
                || rows_through(2),
                move |cursor| match cursor {
                    Some("c1") => Ok(vec![issuance(2, &["example.test"]), bad_row.clone()]),
                    _ => Err("fixture_cursor_unexpected"),
                },
                caa_response,
            )
            .await?;
            let reading =
                observe_with(api(&fixture), &domain(), Some(state_through(1)?), NOW).await;
            assert_eq!(reading.error, Some(code));
            assert!(has_finding(
                &reading.findings,
                "ct_new_certificate",
                2,
                true
            ));
            assert_eq!(reading.findings.len(), 1);
            let state = reading.next.ok_or("fixture_no_snapshot")?;
            assert_eq!(state.cursor.as_deref(), Some("c2"));
            assert_eq!(state.unexpired.len(), 2);
            state.validate()?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn ct_page_limit_requires_an_empty_page_and_resumes_after_a_baseline() -> Result<()> {
        let count = Arc::new(AtomicU8::new((MAX_PAGES - 1) as u8));
        let upstream = count.clone();
        let pages = count.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || rows_through(usize::from(upstream.load(Ordering::Relaxed))),
            move |cursor| {
                let next = cursor.map_or(Ok(1), |id| {
                    let id = id.strip_prefix('c').ok_or("fixture_cursor_unexpected")?;
                    Ok::<_, &str>(
                        id.parse::<usize>()
                            .map_err(|_| "fixture_cursor_unexpected")?
                            + 1,
                    )
                })?;
                Ok((next <= usize::from(pages.load(Ordering::Relaxed)))
                    .then(|| issuance(next, &["example.test"]))
                    .into_iter()
                    .collect())
            },
            caa_response,
        )
        .await?;
        let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(reading.error, None);
        let initial = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(initial.unexpired.len(), MAX_PAGES - 1);
        initial.validate()?;

        count.store(MAX_PAGES as u8, Ordering::Relaxed);
        let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
        assert_eq!(reading.error, Some("ct_page_limit"));
        assert!(reading.next.is_none());

        count.store((2 * MAX_PAGES) as u8, Ordering::Relaxed);
        let reading = observe_with(api(&fixture), &domain(), Some(initial), NOW).await;
        assert_eq!(reading.error, Some("ct_page_limit"));
        assert_eq!(reading.findings.len(), MAX_PAGES);
        let partial = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(partial.unexpired.len(), 2 * MAX_PAGES - 1);
        partial.validate()?;
        let reading = observe_with(api(&fixture), &domain(), Some(partial), NOW).await;
        assert_eq!(reading.error, None);
        assert!(has_finding(
            &reading.findings,
            "ct_new_certificate",
            2 * MAX_PAGES,
            true
        ));
        assert_eq!(reading.findings.len(), 1);
        let complete = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(complete.unexpired.len(), 2 * MAX_PAGES);
        assert_eq!(complete.cursor, Some(format!("c{}", 2 * MAX_PAGES)));
        complete.validate()
    }

    #[test]
    fn ct_page_item_limit_checks_the_first_excess_row() -> Result<()> {
        let row = issuance(1, &["example.test"]);
        let exact = json!(vec![row.clone(); MAX_ROWS_PER_PAGE]).to_string();
        let over = json!(vec![row; MAX_ROWS_PER_PAGE + 1]).to_string();
        assert!(over.len() < MAX_PAGE_BYTES);
        assert_eq!(decode_page(exact.as_bytes())?.len(), MAX_ROWS_PER_PAGE);
        assert_eq!(
            decode_page(over.as_bytes()).err(),
            Some("ct_page_item_limit")
        );
        Ok(())
    }

    #[test]
    fn ct_pages_reject_invalid_json_and_issuance_shapes() {
        assert_eq!(decode_page(b"[").err(), Some("invalid_json"));
        assert_eq!(decode_page(b"[{}]").err(), Some("ct_invalid_page"));
    }

    #[tokio::test]
    async fn ct_issuance_limit_checks_the_first_excess_active_certificate() -> Result<()> {
        let excess = Arc::new(AtomicBool::new(false));
        let upstream = excess.clone();
        let pages = excess.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || {
                let start = usize::from(upstream.load(Ordering::Relaxed));
                (1 + start..=MAX_ISSUANCES + start)
                    .map(|index| issuance(index, &["example.test"]))
                    .collect()
            },
            move |cursor| {
                let exact = format!("c{MAX_ISSUANCES}");
                let before = format!("c{}", MAX_ISSUANCES - 1);
                match cursor {
                    Some(id) if id == before => {
                        Ok(vec![issuance(MAX_ISSUANCES, &["example.test"])])
                    }
                    Some(id) if id == exact && pages.load(Ordering::Relaxed) => {
                        Ok(vec![issuance(MAX_ISSUANCES + 1, &["example.test"])])
                    }
                    Some(id) if id == exact => Ok(vec![]),
                    _ => Err("fixture_cursor_unexpected"),
                }
            },
            caa_response,
        )
        .await?;
        // Phase two omits an older certificate from the reference while it is
        // still active locally. That allows a confirmed row past the state cap.
        let initial = state_through(MAX_ISSUANCES - 1)?;
        let reading = observe_with(api(&fixture), &domain(), Some(initial), NOW).await;
        assert_eq!(reading.error, None);
        let exact = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(exact.unexpired.len(), MAX_ISSUANCES);
        exact.validate()?;
        excess.store(true, Ordering::Relaxed);
        let reading = observe_with(api(&fixture), &domain(), Some(exact), NOW).await;
        assert_eq!(reading.error, Some("ct_issuance_limit"));
        assert!(reading.next.is_none());
        assert!(reading.findings.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn ct_cursor_tracking_limit_counts_relisted_fingerprints() -> Result<()> {
        let fixture = ct_fixture(
            OBSERVED_AT,
            || rows_through(1),
            |cursor| {
                let start: usize = cursor
                    .and_then(|id| id.strip_prefix('c'))
                    .ok_or("fixture_cursor_unexpected")?
                    .parse()
                    .map_err(|_| "fixture_cursor_unexpected")?;
                let end = (start + MAX_ROWS_PER_PAGE).min(MAX_ISSUANCES + 1);
                Ok((start + 1..=end)
                    .map(|index| {
                        let mut row = issuance(1, &["example.test"]);
                        row["id"] = json!(format!("c{index}"));
                        row
                    })
                    .collect())
            },
            caa_response,
        )
        .await?;
        let mut baseline = state_through(1)?;
        baseline.cursor = Some("c0".to_owned());
        let stopped = observe_with(api(&fixture), &domain(), Some(baseline), NOW).await;
        assert_eq!(stopped.error, Some("ct_cursor_did_not_progress"));
        assert!(stopped.findings.is_empty());
        let state = stopped.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(state.cursor, Some(format!("c{MAX_ISSUANCES}")));
        assert_eq!(state.unexpired.len(), 1);
        state.validate()
    }

    #[tokio::test]
    async fn ct_reference_inventory_rejects_the_first_excess_issuance() -> Result<()> {
        let excess = Arc::new(AtomicBool::new(false));
        let upstream = excess.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || rows_through(MAX_ISSUANCES + usize::from(upstream.load(Ordering::Relaxed))),
            |_| Err("fixture_unexpected_list_request"),
            caa_response,
        )
        .await?;
        let domain = domain();
        assert_eq!(
            load_reference(&api(&fixture), &domain, NOW).await?.len(),
            MAX_ISSUANCES
        );
        excess.store(true, Ordering::Relaxed);
        assert_eq!(
            load_reference(&api(&fixture), &domain, NOW).await.err(),
            Some("ct_reference_invalid")
        );
        Ok(())
    }

    #[tokio::test]
    async fn ct_caa_lookup_limit_latches_the_first_excess_name_and_continues() -> Result<()> {
        use crate::dns::caa::MAX_CAA_LOOKUPS;

        for names in [MAX_CAA_LOOKUPS - 1, MAX_CAA_LOOKUPS] {
            let mut row = issuance(2, &["example.test"]);
            row["dns_names"] = json!(
                (0..names)
                    .map(|index| format!("n{index:03}.example.test"))
                    .collect::<Vec<_>>()
            );
            let rows = vec![
                issuance(1, &["example.test"]),
                row,
                issuance(3, &["example.test"]),
            ];
            let reference = rows.clone();
            let fixture = ct_fixture(
                OBSERVED_AT,
                move || reference.clone(),
                move |cursor| match cursor {
                    None => Ok(rows.clone()),
                    Some("c3") => Ok(vec![]),
                    _ => Err("fixture_cursor_unexpected"),
                },
                caa_response,
            )
            .await?;
            let reading = observe_with(api(&fixture), &domain(), None, NOW).await;
            assert_eq!(reading.error, None);
            if names == MAX_CAA_LOOKUPS {
                assert_unassessed(&reading.findings, 2, "ct_caa_lookup_limit")?;
            } else {
                assert!(reading.findings.iter().all(|finding| !finding.drift));
            }
            let complete = reading.next.ok_or("fixture_no_snapshot")?;
            assert_eq!(complete.cursor.as_deref(), Some("c3"));
            assert_eq!(complete.unexpired.len(), 3);
            complete.validate()?;
            let requests = fixture.requests.lock().map_err(|_| "fixture_lock")?;
            let owners: BTreeSet<_> = requests
                .iter()
                .filter(|request| request.target == "/dns-query")
                .map(caa_question_owner)
                .collect::<Result<_>>()?;
            let expected: BTreeSet<_> = std::iter::once("example.test.".to_owned())
                .chain((0..MAX_CAA_LOOKUPS - 1).map(|index| format!("n{index:03}.example.test.")))
                .collect();
            assert_eq!(owners, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn ct_deadline_leaves_untried_rows_for_the_next_poll() -> Result<()> {
        let rows = vec![
            issuance(1, &["example.test"]),
            issuance(2, &["z.example.test"]),
            issuance(3, &["slow.example.test", "*.z.example.test"]),
            issuance(4, &["example.test"]),
        ];
        let reference = rows.clone();
        let first_page = rows[1..].to_vec();
        let delay = Arc::new(std::sync::Mutex::new(None::<Instant>));
        let upstream = delay.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || reference.clone(),
            move |cursor| match cursor {
                Some("c1") => Ok(first_page.clone()),
                _ => Err("fixture_cursor_unexpected"),
            },
            move |request| {
                if caa_question_owner(request)? == "slow.example.test."
                    && let Some(deadline) = upstream.lock().map_err(|_| "fixture_lock")?.take()
                {
                    // Expire the budget at the first lookup for c3, after c2 cached
                    // the policy for the wildcard's base name.
                    std::thread::sleep(
                        deadline.saturating_duration_since(Instant::now())
                            + Duration::from_millis(5),
                    );
                }
                caa_response(request)
            },
        )
        .await?;
        let mut scan_api = api(&fixture);
        scan_api.deadline = Instant::now() + Duration::from_millis(750);
        *delay.lock().map_err(|_| "fixture_lock")? = Some(scan_api.deadline);
        let stopped = observe_with(scan_api, &domain(), Some(state_through(1)?), NOW).await;
        assert_eq!(stopped.error, Some("deadline_exceeded"));
        assert!(has_finding(
            &stopped.findings,
            "ct_new_certificate",
            3,
            true
        ));
        assert!(has_finding(
            &stopped.findings,
            "ct_unexpected_wildcard",
            3,
            true
        ));
        assert!(has_finding(
            &stopped.findings,
            "ct_assessment_incomplete",
            3,
            true
        ));
        assert!(!has_finding(&stopped.findings, "ct_caa_mismatch", 3, true));
        assert!(!has_finding(
            &stopped.findings,
            "ct_new_certificate",
            4,
            true
        ));
        let partial = stopped.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(partial.cursor.as_deref(), Some("c3"));
        assert_eq!(partial.unexpired.len(), 3);
        partial.validate()?;
        let next_page = rows[3..].to_vec();
        let retry = ct_fixture(
            OBSERVED_AT,
            move || rows.clone(),
            move |cursor| match cursor {
                Some("c3") => Ok(next_page.clone()),
                Some("c4") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let resumed = observe_with(api(&retry), &domain(), Some(partial), NOW).await;
        assert_eq!(resumed.error, None);
        assert_eq!(resumed.findings.len(), 1);
        assert!(has_finding(
            &resumed.findings,
            "ct_new_certificate",
            4,
            true
        ));
        assert_eq!(
            resumed.next.ok_or("fixture_no_snapshot")?.cursor.as_deref(),
            Some("c4")
        );
        Ok(())
    }

    #[tokio::test]
    async fn ct_relisted_fingerprint_advances_the_cursor_without_another_assessment() -> Result<()>
    {
        let mut row = issuance(1, &["*.example.test"]);
        row["id"] = json!("c2");
        let item: Issuance = serde_json::from_value(row.clone()).map_err(|_| "fixture_issuance")?;
        let digest = validate_issuance(&item, "example.test")?.digest;
        let mut baseline = state_through(1)?;
        baseline
            .attestations
            .as_mut()
            .ok_or("fixture_claims_missing")?
            .insert(item.cert_sha256, digest);
        let reference = row.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || vec![reference.clone()],
            move |cursor| match cursor {
                Some("c1") => Ok(vec![row.clone()]),
                Some("c2") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let reading = observe_with(api(&fixture), &domain(), Some(baseline), NOW).await;
        assert_eq!(reading.error, None);
        assert!(reading.findings.is_empty());
        let state = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(state.cursor.as_deref(), Some("c2"));
        state.validate()
    }

    #[tokio::test]
    async fn ct_relisted_fingerprint_with_changed_claims_is_assessed_again() -> Result<()> {
        let mut row = issuance(1, &["*.example.test"]);
        row["id"] = json!("c2");
        let reference = row.clone();
        let fixture = ct_fixture(
            OBSERVED_AT,
            move || vec![reference.clone()],
            move |cursor| match cursor {
                Some("c1") => Ok(vec![row.clone()]),
                Some("c2") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let reading = observe_with(api(&fixture), &domain(), Some(state_through(1)?), NOW).await;
        assert_eq!(reading.error, None);
        assert!(has_finding(
            &reading.findings,
            "ct_unexpected_wildcard",
            1,
            true
        ));
        assert!(has_finding(&reading.findings, "ct_caa_mismatch", 1, true));
        assert!(!has_finding(
            &reading.findings,
            "ct_new_certificate",
            1,
            true
        ));
        let state = reading.next.ok_or("fixture_no_snapshot")?;
        assert_eq!(state.cursor.as_deref(), Some("c2"));
        state.validate()
    }

    fn rows_through(count: usize) -> Vec<serde_json::Value> {
        (1..=count)
            .map(|index| issuance(index, &["example.test"]))
            .collect()
    }

    fn state_through(count: usize) -> Result<State> {
        let mut state = State {
            cursor: Some(format!("c{count}")),
            unexpired: BTreeMap::new(),
            attestations: Some(BTreeMap::new()),
        };
        for row in rows_through(count) {
            let item: Issuance = serde_json::from_value(row).map_err(|_| "fixture_issuance")?;
            let certificate = validate_issuance(&item, "example.test")?;
            state
                .unexpired
                .insert(item.cert_sha256.clone(), certificate.not_after);
            state
                .attestations
                .as_mut()
                .ok_or("fixture_claims_missing")?
                .insert(item.cert_sha256, certificate.digest);
        }
        state.validate()?;
        Ok(state)
    }

    pub(crate) fn has_finding(findings: &[Finding], code: &str, index: usize, drift: bool) -> bool {
        let fingerprint = format!("{index:064x}");
        findings.iter().any(|finding| {
            finding.code == code
                && finding.drift == drift
                && finding.certificate.as_deref() == Some(&fingerprint)
        })
    }

    fn caa_question_owner(request: &Request) -> Result<String> {
        let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns_query")?;
        let question = query.queries.first().ok_or("fixture_dns_question")?;
        assert_eq!(question.query_type(), RecordType::CAA);
        Ok(question.name().to_ascii())
    }

    pub(crate) fn caa_response(request: &Request) -> Result<Vec<u8>> {
        let query = Message::from_vec(&request.body).map_err(|_| "fixture_dns_query")?;
        let question = query.queries.first().ok_or("fixture_dns_question")?;
        assert_eq!(question.query_type(), RecordType::CAA);
        let name = question.name();
        let mut answer = Message::response(query.metadata.id, OpCode::Query);
        answer.metadata.recursion_available = true;
        answer.add_query(question.clone());
        match name.to_ascii().as_str() {
            "www.example.test." => {
                answer.add_answer(Record::from_rdata(
                    name.clone(),
                    200,
                    RData::CNAME(CNAME(dns::name("edge.cdn.test")?)),
                ));
            }
            "edge.cdn.test." => {
                let origin = dns::name("cdn.test")?;
                let soa = SOA::new(origin.clone(), origin.clone(), 1, 3600, 600, 86_400, 60);
                answer.add_authority(Record::from_rdata(origin, 60, RData::SOA(soa)));
            }
            "fail.example.test." => {
                answer.add_answer(Record::from_rdata(
                    name.clone(),
                    200,
                    RData::CNAME(CNAME(dns::name("broken.cdn.test")?)),
                ));
            }
            "broken.cdn.test." => {
                answer.metadata.response_code = ResponseCode::ServFail;
            }
            owner if in_domain(owner.trim_suffix('.'), "example.test") => {
                let allowed = CAA::new_issue(false, Some(dns::name("issuer.test")?), Vec::new());
                let denied = CAA::new_issuewild(false, None, Vec::new());
                answer.add_answer(Record::from_rdata(name.clone(), 200, RData::CAA(allowed)));
                answer.add_answer(Record::from_rdata(name.clone(), 200, RData::CAA(denied)));
            }
            _ => return Err("fixture_dns_name_unexpected"),
        }
        let body = answer.to_vec().map_err(|_| "fixture_dns_answer")?;
        Ok(Request::response(
            "200 OK",
            "Content-Type: application/dns-message\r\n",
            &body,
        ))
    }
}
