pub mod caa;
mod evidence;
mod rdap;
pub mod security;
mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::{StreamExt, stream};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::config::Domain;
use crate::input::Result;
use crate::net::public_ip;
use crate::report::{AuthorityChange, Evidence, Finding};
use evidence::{
    LookupFailure, lookup, question_fields, record_change, record_values, response_outcome,
    safe_name, source,
};
use rdap::Registration;
use wire::{AnswerData, owner_set};

pub use wire::Resolver;

type Answers = BTreeMap<(Name, RecordType), AnswerData>;
type RecordSets = BTreeMap<String, BTreeSet<String>>;
type LookupResult<T> = std::result::Result<T, LookupFailure>;

const APEX_TYPES: [RecordType; 7] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::NS,
    RecordType::MX,
    RecordType::TXT,
    RecordType::CNAME,
    RecordType::CAA,
];
const MAX_NAMESERVERS: usize = 16;
const MAX_ADDRESSES_PER_FAMILY: usize = 3;
const CONCURRENCY: usize = 4;
const TCP_REQUEST_BUDGET: Duration = Duration::from_secs(2);
pub const DOMAIN_BUDGET: Duration = Duration::from_secs(40);

#[derive(Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Validation {
    Authenticated,
    Unsigned,
    Invalid,
    Absent,
}

#[derive(Deserialize, Serialize)]
pub struct Snapshot {
    validation: Validation,
    records: RecordSets,
    authority: BTreeMap<String, Authoritative>,
    #[serde(default)]
    registration_skipped: bool,
    registration: Option<Registration>,
    expiry_threshold: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq, Serialize)]
struct Authoritative {
    ttls: BTreeMap<String, BTreeSet<u32>>,
    keys: BTreeSet<String>,
}

struct Collected {
    records: RecordSets,
    authority: BTreeMap<String, Authoritative>,
    apex_a_gap: Option<LookupFailure>,
}

struct Recursive {
    records: Answers,
    inferred: RecordSets,
    servers: BTreeSet<Name>,
    apex_a_gap: Option<LookupFailure>,
}

#[derive(Default)]
pub struct Observation {
    pub snapshot: Option<Snapshot>,
    pub findings: Vec<Finding>,
    pub errors: Vec<&'static str>,
}

impl Observation {
    fn lookup_failed(&mut self, failure: LookupFailure) {
        self.errors.push(failure.code);
        self.findings.push(failure.finding());
    }

    fn record_registration(
        &mut self,
        registration: Result<rdap::Observation>,
        now: i64,
    ) -> Result<rdap::Observation> {
        match &registration {
            Ok(rdap::Observation::Skipped) => return registration,
            Ok(rdap::Observation::Registered(registration)) => {
                if let Some(expiry) = registration.expiry() {
                    if let Some(code) = rdap::expiry_threshold(expiry, now) {
                        self.findings.push(Finding::new(code, 1, true));
                    }
                } else {
                    self.errors.push("rdap_expiry_unpublished");
                }
            }
            Ok(rdap::Observation::Absent) => {
                self.findings
                    .push(Finding::new("rdap_registration_absent", 1, true));
            }
            Err(code) => {
                if *code == "rdap_approval_mismatch" {
                    self.findings.push(Finding::new(code, 1, true));
                }
                self.errors.push(code);
            }
        }
        registration
    }

    fn record_collected(
        &mut self,
        collected: Collected,
        registration: Result<rdap::Observation>,
        validation: Validation,
        previous: Option<&Snapshot>,
        apex: &Name,
        now: i64,
    ) {
        let Collected {
            mut records,
            authority,
            apex_a_gap,
        } = collected;
        let registration = registration.and_then(|observed| {
            let registration = match observed {
                rdap::Observation::Skipped => return Ok((None, true)),
                rdap::Observation::Absent => None,
                rdap::Observation::Registered(registration) => Some(registration),
            };
            let compared_ds =
                rdap::verify_delegation(registration.as_ref(), &records, apex, validation)
                    .inspect_err(|&code| self.errors.push(code))?;
            if compared_ds {
                records.remove(&question_key(apex, RecordType::DS));
            }
            Ok((registration, false))
        });
        let registration_complete = registration.is_ok();
        let (registration, registration_skipped) = registration.unwrap_or((None, true));
        records.remove(&question_key(apex, RecordType::DNSKEY));
        let expiry_threshold = registration
            .as_ref()
            .and_then(Registration::expiry)
            .and_then(|expiry| rdap::expiry_threshold(expiry, now))
            .map(str::to_owned);
        let snapshot = Snapshot {
            validation,
            records,
            authority,
            registration_skipped,
            registration,
            expiry_threshold,
        };
        self.complete(
            snapshot,
            previous,
            apex,
            apex_a_gap.is_some(),
            registration_complete,
        );
        if let Some(gap) = apex_a_gap {
            self.findings.push(gap.finding());
        }
    }

    fn complete(
        &mut self,
        mut snapshot: Snapshot,
        previous: Option<&Snapshot>,
        apex: &Name,
        apex_a_disagrees: bool,
        registration_complete: bool,
    ) {
        if let Some(old) = previous {
            if apex_a_disagrees {
                snapshot.retain_apex_a(old, apex);
            }
            self.findings.extend(snapshot.changes(old, apex));
        }
        if registration_complete && self.errors.is_empty() {
            self.snapshot = Some(snapshot);
        }
        // The apex A gap still reaches health and history when other records advance.
        if apex_a_disagrees {
            self.errors.push("dns_apex_a_sources_disagree");
        }
    }
}

pub fn name(value: &str) -> Result<Name> {
    Name::from_ascii(format!("{value}.")).map_err(|_| "dns_invalid_name")
}

async fn soa(resolver: Resolver<'_>, apex: &Name) -> LookupResult<Validation> {
    match resolver.query(apex, RecordType::SOA, false).await {
        Ok(message) => {
            let present = !owner_set(&message, apex, RecordType::SOA)
                .map_err(|code| LookupFailure::new(apex, RecordType::SOA, code))?
                .is_empty();
            Ok(if present && message.metadata.authentic_data {
                Validation::Authenticated
            } else if present {
                Validation::Unsigned
            } else {
                Validation::Absent
            })
        }
        Err(failure) if failure.code == "dns_servfail" => {
            let unchecked = resolver.query(apex, RecordType::SOA, true).await;
            if unchecked.is_ok_and(|message| {
                owner_set(&message, apex, RecordType::SOA).is_ok_and(|records| !records.is_empty())
            }) {
                Ok(Validation::Invalid)
            } else {
                Err(failure.recode("dns_soa_servfail"))
            }
        }
        Err(code) => Err(code),
    }
}

pub async fn observe(
    client: &Client,
    domain: &Domain,
    previous: Option<&Snapshot>,
    now: i64,
    deadline: Instant,
) -> Observation {
    let mut observation = Observation::default();
    let apex = match name(&domain.name) {
        Ok(apex) => apex,
        Err(code) => {
            observation.errors.push(code);
            return observation;
        }
    };
    let resolver = Resolver::new(client, deadline);
    let (validation, registration) = tokio::join!(
        soa(resolver, &apex),
        rdap::observe(client, domain, deadline),
    );
    if let Ok(validation) = validation {
        if validation == Validation::Invalid {
            observation.findings.push(
                Finding::new("dnssec_validation_failed", 1, true).with_detail(Evidence::Lookup(
                    lookup(&apex, RecordType::SOA, "validation_rejected"),
                )),
            );
            observation.errors.push("dns_validating_resolver_rejected");
        } else if validation == Validation::Absent {
            observation
                .findings
                .push(
                    Finding::new("dns_zone_absent", 1, true).with_detail(Evidence::Lookup(lookup(
                        &apex,
                        RecordType::SOA,
                        "soa_absent",
                    ))),
                );
        }
        if validation != Validation::Authenticated
            && previous.is_some_and(|old| old.validation == Validation::Authenticated)
        {
            observation
                .findings
                .push(Finding::new("dnssec_validation_lost", 1, true));
        }
    }
    let registration = observation.record_registration(registration, now);
    let validation = match validation {
        Ok(validation) => validation,
        Err(failure) => {
            observation.lookup_failed(failure);
            return observation;
        }
    };
    if validation == Validation::Invalid {
        return observation;
    }

    let result = collect(resolver, &apex, domain, validation, deadline).await;
    match result {
        Ok(collected) => {
            observation.record_collected(collected, registration, validation, previous, &apex, now);
        }
        Err(failure) => observation.lookup_failed(failure),
    }
    observation
}

async fn collect(
    resolver: Resolver<'_>,
    apex: &Name,
    domain: &Domain,
    validation: Validation,
    deadline: Instant,
) -> LookupResult<Collected> {
    let Recursive {
        records,
        inferred,
        servers,
        mut apex_a_gap,
    } = recursive_records(resolver, apex, domain, validation).await?;
    let ns_error = |code| LookupFailure::new(apex, RecordType::NS, code);
    if servers.len() > MAX_NAMESERVERS {
        return Err(ns_error("authoritative_nameserver_limit"));
    }
    if validation == Validation::Absent {
        if records
            .values()
            .any(|answer| !answer.values.is_empty() || answer.alias.is_some())
        {
            return Err(ns_error("dns_inconsistent_apex"));
        }
        return Ok(Collected {
            records: values(records, inferred),
            authority: BTreeMap::new(),
            apex_a_gap: None,
        });
    }
    if servers.len() < 2 {
        return Err(ns_error("authoritative_insufficient_sources"));
    }
    let questions: Vec<_> = records
        .keys()
        .filter(|(_, kind)| *kind != RecordType::DS)
        .cloned()
        .collect();
    let questions = questions.as_slice();
    let expected = &records;
    let apex_a_key = question_key(apex, RecordType::A);
    let mut apex_a_ttls = BTreeSet::new();
    let mut authority: BTreeMap<String, Authoritative> = BTreeMap::new();
    let mut responders = BTreeSet::new();
    let mut apex_a_samples = Vec::new();
    let mut checks = stream::iter(servers.iter().map(|server: &Name| async move {
        let sample =
            authoritative_server(resolver, apex, server, questions, expected, deadline).await?;
        Ok::<_, LookupFailure>((server.to_ascii(), sample))
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some(result) = checks.next().await {
        let (server, (address, mut observation, gap)) = result?;
        responders.insert(address);
        let ttls = observation.ttls.remove(&apex_a_key);
        if let Some(gap) = gap {
            apex_a_samples.extend(gap.evidence.sources);
        } else if let Some(ttls) = &ttls {
            let mut sample = source(safe_server(&server), "answer");
            sample.ttls.extend(ttls.iter().copied());
            apex_a_samples.push(sample);
        }
        apex_a_ttls.insert(ttls);
        if let Some((first_server, first)) = authority.first_key_value()
            && first != &observation
        {
            return Err(authority_disagreement(
                apex,
                first_server,
                first,
                &server,
                &observation,
            ));
        }
        authority.insert(server, observation);
    }
    if responders.len() < 2 {
        let mut failure = ns_error("authoritative_insufficient_sources");
        failure.evidence.sources = authority
            .keys()
            .take(4)
            .map(|server| source(safe_server(server), "shared_address"))
            .collect();
        return Err(failure);
    }
    drop(checks);
    // An absent sample disagrees. A corroborated empty A RRset has an empty TTL set.
    let apex_a_ttls = apex_a_ttls
        .first()
        .filter(|_| apex_a_ttls.len() == 1)
        .and_then(Option::as_ref);
    let mut records = values(records, inferred);
    if let Some(ttls) = apex_a_ttls {
        for sample in authority.values_mut() {
            sample.ttls.insert(apex_a_key.clone(), ttls.clone());
        }
    } else {
        records.remove(&apex_a_key);
        if apex_a_gap.is_none() {
            let mut failure =
                LookupFailure::new(apex, RecordType::A, "dns_apex_a_sources_disagree");
            // Keep a contrasting sample even when most servers agree.
            if let Some(first) = apex_a_samples.first() {
                failure.evidence.sources.push(first.clone());
                if let Some(other) = apex_a_samples
                    .iter()
                    .find(|other| first.ttls != other.ttls || first.records != other.records)
                {
                    failure.evidence.sources.push(other.clone());
                }
            }
            apex_a_gap = Some(failure);
        }
    }
    Ok(Collected {
        records,
        authority,
        apex_a_gap,
    })
}

async fn recursive_records(
    resolver: Resolver<'_>,
    apex: &Name,
    domain: &Domain,
    validation: Validation,
) -> LookupResult<Recursive> {
    let mut questions: Vec<_> = APEX_TYPES
        .into_iter()
        .map(|kind| (apex.clone(), kind))
        .collect();
    questions.push((apex.clone(), RecordType::DNSKEY));
    let mut servers = BTreeSet::new();
    let mut records = Answers::new();
    let mut inferred = RecordSets::new();
    let children = child_types(&domain.subdomains, &domain.txt_names)
        .map_err(|code| LookupFailure::new(apex, RecordType::CNAME, code))?;
    let mut apex_a_gap = None;
    let mut aliases = stream::iter(children.iter().map(|(owner, kinds)| async move {
        let message = resolver.query(owner, RecordType::CNAME, false).await?;
        let answer = AnswerData::read(&message, owner, RecordType::CNAME)
            .map_err(|code| LookupFailure::new(owner, RecordType::CNAME, code))?;
        Ok::<_, LookupFailure>((owner, kinds, answer))
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some(alias) = aliases.next().await {
        let (owner, kinds, answer) = alias?;
        if answer.alias.is_some() || answer.code == ResponseCode::NXDomain {
            // Neither an alias nor a nonexistent owner can hold A, AAAA or TXT.
            for kind in kinds {
                inferred.insert(question_key(owner, *kind), BTreeSet::new());
            }
        } else {
            questions.extend(kinds.iter().map(|kind| (owner.clone(), *kind)));
        }
        let question = (owner.clone(), RecordType::CNAME);
        records.insert(question, answer);
    }
    let ds_question = (apex.clone(), RecordType::DS);
    let recursive = questions.iter().chain(std::iter::once(&ds_question));
    let mut queries = stream::iter(recursive.map(|(owner, kind)| async move {
        (owner, kind, resolver.query(owner, *kind, false).await)
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some((owner, kind, result)) = queries.next().await {
        let failure = |code| LookupFailure::new(owner, *kind, code);
        let response = match result {
            Err(gap)
                if gap.code == "dns_sources_disagree"
                    && owner == apex
                    && *kind == RecordType::A
                    && validation != Validation::Absent =>
            {
                apex_a_gap = Some(gap.recode("dns_apex_a_sources_disagree"));
                continue;
            }
            result => result?,
        };
        if owner == apex
            && validation != Validation::Absent
            && response.metadata.response_code == ResponseCode::NXDomain
        {
            return Err(failure("dns_inconsistent_apex"));
        }
        let rrset = owner_set(&response, owner, *kind).map_err(failure)?;
        if *kind == RecordType::NS {
            for record in &rrset {
                if let RData::NS(server) = &record.data {
                    servers.insert(server.0.to_lowercase());
                }
            }
        }
        let answer = AnswerData::read(&response, owner, *kind).map_err(failure)?;
        if owner != apex && (answer.alias.is_some() || answer.code != ResponseCode::NoError) {
            // The preceding CNAME question proved that this owner exists without an alias.
            return Err(failure("dns_inconsistent_child_cname"));
        }
        records.insert((owner.clone(), *kind), answer);
    }
    Ok(Recursive {
        records,
        inferred,
        servers,
        apex_a_gap,
    })
}

fn child_types(
    subdomains: &[String],
    txt_names: &[String],
) -> Result<BTreeMap<Name, Vec<RecordType>>> {
    let mut children = BTreeMap::new();
    for child in subdomains {
        children.insert(name(child)?, vec![RecordType::A, RecordType::AAAA]);
    }
    for child in txt_names {
        children
            .entry(name(child)?)
            .or_default()
            .push(RecordType::TXT);
    }
    Ok(children)
}

fn values(answers: Answers, mut inferred: RecordSets) -> RecordSets {
    for ((owner, kind), answer) in answers {
        inferred.insert(question_key(&owner, kind), answer.values);
    }
    inferred
}

async fn authoritative_server(
    resolver: Resolver<'_>,
    apex: &Name,
    server: &Name,
    questions: &[(Name, RecordType)],
    expected: &Answers,
    deadline: Instant,
) -> LookupResult<(IpAddr, Authoritative, Option<LookupFailure>)> {
    let (ipv4, ipv6) = tokio::join!(
        resolver.resolved_lookup(server, RecordType::A),
        resolver.resolved_lookup(server, RecordType::AAAA),
    );
    let ipv4 = ipv4?;
    let ipv6 = ipv6?;
    if ipv4.records.is_empty() && ipv6.records.is_empty() {
        let code = "authoritative_address_unavailable";
        let evidence = ipv4.evidence(server, RecordType::A, ipv4.outcome);
        return Err(LookupFailure {
            code,
            evidence: Box::new(evidence),
        });
    }
    let mut ipv4 = public_nameserver_addresses(&ipv4.records);
    let mut ipv6 = public_nameserver_addresses(&ipv6.records);
    let mut addresses = Vec::new();
    for _ in 0..MAX_ADDRESSES_PER_FAMILY {
        for address in [ipv4.next(), ipv6.next()].into_iter().flatten() {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    if addresses.is_empty() {
        return Err(LookupFailure::new(
            server,
            RecordType::NS,
            "authoritative_address_not_public",
        ));
    }
    let mut fault = None;
    for address in addresses {
        let expiry = sample_deadline(questions.len(), Instant::now(), deadline);
        match sample_server(address, server, apex, questions, expected, expiry).await {
            Ok((observation, gap)) => return Ok((address.ip(), observation, gap)),
            Err(failure) if failure.code == "authoritative_sources_disagree" => {
                return Err(failure);
            }
            Err(failure) => fault = Some(failure),
        }
    }
    Err(fault.unwrap_or_else(|| {
        LookupFailure::new(server, RecordType::NS, "authoritative_address_unavailable")
    }))
}

fn safe_server(server: &str) -> String {
    safe_name(server).unwrap_or_else(|| "[redacted]".to_owned())
}

fn authority_disagreement(
    apex: &Name,
    first_server: &str,
    first: &Authoritative,
    second_server: &str,
    second: &Authoritative,
) -> LookupFailure {
    let code = "authoritative_sources_disagree";
    let mut failure = LookupFailure::new(apex, RecordType::DNSKEY, code);
    if first.keys == second.keys {
        let different = first
            .ttls
            .keys()
            .chain(second.ttls.keys())
            .find(|key| first.ttls.get(*key) != second.ttls.get(*key));
        if let Some((owner, kind)) = different.and_then(|key| question_fields(key)) {
            failure.evidence.owner = owner;
            failure.evidence.record_type = kind;
        }
        for (server, sample) in [(first_server, first), (second_server, second)] {
            let mut evidence = source(safe_server(server), "answer");
            evidence.ttls.extend(
                different
                    .and_then(|key| sample.ttls.get(key))
                    .into_iter()
                    .flatten()
                    .copied(),
            );
            failure.evidence.sources.push(evidence);
        }
        return failure;
    }
    for (server, sample) in [(first_server, first), (second_server, second)] {
        let mut evidence = source(safe_server(server), "answer");
        evidence.records = Some(record_values("DNSKEY", sample.keys.iter()));
        failure.evidence.sources.push(evidence);
    }
    failure
}

fn sample_deadline(questions: usize, now: Instant, domain_deadline: Instant) -> Instant {
    let batches = u32::try_from(questions.div_ceil(CONCURRENCY)).unwrap_or(u32::MAX);
    let budget = Duration::from_secs(8).max(TCP_REQUEST_BUDGET.saturating_mul(batches));
    domain_deadline.min(now + budget)
}

fn public_nameserver_addresses(records: &[RData]) -> impl Iterator<Item = SocketAddr> {
    records
        .iter()
        .filter_map(|record| match record {
            RData::A(address) => Some(IpAddr::V4(address.0)),
            RData::AAAA(address) => Some(IpAddr::V6(address.0)),
            _ => None,
        })
        .filter(|address| public_ip(*address))
        .map(|address| SocketAddr::new(address, 53))
}

async fn sample_server(
    address: SocketAddr,
    server: &Name,
    apex: &Name,
    questions: &[(Name, RecordType)],
    expected: &Answers,
    deadline: Instant,
) -> LookupResult<(Authoritative, Option<LookupFailure>)> {
    let mut observation = Authoritative {
        ttls: BTreeMap::new(),
        keys: BTreeSet::new(),
    };
    let mut apex_a_gap = None;
    let mut queries = stream::iter(questions.iter().map(|question| async move {
        let (owner, kind) = question;
        let failure = |code| {
            let mut failure = LookupFailure::new(owner, *kind, code);
            let mut origin = source(safe_server(&server.to_ascii()), code);
            origin.address = Some(address.ip());
            failure.evidence.sources.push(origin);
            failure
        };
        // Some authorities stop answering after the first question on a connection.
        let attempt = deadline.min(Instant::now() + TCP_REQUEST_BUDGET);
        let mut connection = wire::connect(address, attempt).await.map_err(failure)?;
        let response = wire::authoritative(&mut connection, owner, *kind, attempt)
            .await
            .map_err(failure)?;
        let recursive = expected
            .get(question)
            .ok_or_else(|| failure("dns_missing_question"))?;
        let evidence =
            authoritative_values(&response, apex, owner, *kind, recursive).map_err(|code| {
                let mut failure = failure(code);
                if let Some(origin) = failure.evidence.sources.first_mut()
                    && let Ok(answer) = AnswerData::read(&response, owner, *kind)
                {
                    origin.outcome = response_outcome(
                        answer.code,
                        answer.values.is_empty(),
                        answer.alias.is_some(),
                    )
                    .to_owned();
                    origin.alias = answer.alias.and_then(|alias| safe_name(&alias.to_ascii()));
                    origin.records = Some(record_values(&kind.to_string(), answer.values.iter()));
                    let ttls: BTreeSet<_> = wire::answers(&response, owner, *kind)
                        .map(|record| record.ttl)
                        .collect();
                    origin.ttls.extend(ttls.into_iter().take(3));
                }
                if code == "authoritative_sources_disagree" {
                    let mut expected = source(
                        "recursive_quorum".to_owned(),
                        response_outcome(
                            recursive.code,
                            recursive.values.is_empty(),
                            recursive.alias.is_some(),
                        ),
                    );
                    expected.alias = recursive
                        .alias
                        .as_ref()
                        .and_then(|alias| safe_name(&alias.to_ascii()));
                    expected.records =
                        Some(record_values(&kind.to_string(), recursive.values.iter()));
                    failure.evidence.sources.push(expected);
                }
                failure
            });
        Ok::<_, LookupFailure>((question, evidence))
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some(sample) = queries.next().await {
        let ((owner, kind), evidence) = sample?;
        let (ttls, values) = match evidence {
            Err(failure)
                if failure.code == "authoritative_sources_disagree"
                    && owner == apex
                    && *kind == RecordType::A =>
            {
                apex_a_gap = Some(failure);
                continue;
            }
            result => result?,
        };
        observation.ttls.insert(question_key(owner, *kind), ttls);
        if *kind == RecordType::DNSKEY {
            observation.keys = values;
        }
    }
    Ok((observation, apex_a_gap))
}

fn authoritative_values(
    response: &Message,
    apex: &Name,
    owner: &Name,
    kind: RecordType,
    recursive: &AnswerData,
) -> Result<(BTreeSet<u32>, BTreeSet<String>)> {
    let records = owner_set(response, owner, kind)?;
    let answer = AnswerData::read(response, owner, kind)?;
    if owner != apex && records.is_empty() && !wire::has_soa(response, |zone| zone == apex) {
        return Err("dns_missing_negative_proof");
    }
    if &answer != recursive {
        return Err("authoritative_sources_disagree");
    }
    let ttls: BTreeSet<_> = records.iter().map(|record| record.ttl).collect();
    if ttls.len() > 1 {
        return Err("authoritative_inconsistent_ttl");
    }
    Ok((ttls, answer.values))
}

fn question_key(owner: &Name, kind: RecordType) -> String {
    format!("{} {kind}", owner.to_ascii())
}

fn record_set(records: &[&Record]) -> BTreeSet<String> {
    let mut values = BTreeSet::new();
    let mut txt_counts = BTreeMap::<_, usize>::new();
    for record in records {
        let value = match &record.data {
            RData::TXT(txt) => {
                let content = hex::encode(txt.txt_data.concat());
                *txt_counts.entry(content).or_default() += 1;
                continue;
            }
            RData::NS(ns) => ns.0.to_lowercase().to_ascii(),
            RData::CNAME(alias) => alias.0.to_lowercase().to_ascii(),
            RData::MX(mx) => format!(
                "{} {}",
                mx.preference,
                mx.exchange.to_lowercase().to_ascii()
            ),
            RData::SOA(soa) => format!(
                "{} {} {} {} {} {} {}",
                soa.mname.to_lowercase(),
                soa.rname.to_lowercase(),
                soa.serial,
                soa.refresh,
                soa.retry,
                soa.expire,
                soa.minimum
            ),
            RData::CAA(caa) => format!(
                "{} {} {}",
                caa.flags(),
                caa.tag.to_ascii_lowercase(),
                hex::encode(&caa.value)
            ),
            data => data.to_string(),
        };
        values.insert(value);
    }
    for (content, count) in txt_counts {
        // The first copy retains its snapshot encoding. Repeat markers cannot collide with hex.
        for copy in 2..=count {
            values.insert(format!("{content}:{copy}"));
        }
        values.insert(content);
    }
    values
}

impl Snapshot {
    fn retain_apex_a(&mut self, previous: &Self, apex: &Name) {
        let key = question_key(apex, RecordType::A);
        if let Some(values) = previous.records.get(&key) {
            self.records.insert(key.clone(), values.clone());
        }
        for (server, current) in &mut self.authority {
            if let Some(ttls) = previous
                .authority
                .get(server)
                .and_then(|old| old.ttls.get(&key))
            {
                current.ttls.insert(key.clone(), ttls.clone());
            }
        }
    }

    fn changes(&self, previous: &Self, apex: &Name) -> Vec<Finding> {
        let mut changes = Vec::new();
        let mut record_changes = Finding::new("dns_record_sets_changed", 0, true);
        let apex_key = question_key(apex, RecordType::CNAME);
        // Corroborated empty RRsets are present. Missing keys have no baseline
        // and cannot establish a record change.
        for (key, records) in &self.records {
            let Some(before) = previous.records.get(key).filter(|old| *old != records) else {
                continue;
            };
            let detail = record_change(key, None, before, records);
            if key != &apex_key
                && let Some(owner) = key.strip_suffix(". CNAME").and_then(safe_name)
            {
                let code = if records.is_empty() {
                    "dns_cname_removed"
                } else {
                    "dns_cname_changed"
                };
                let mut finding = Finding::new(code, 1, true);
                finding.record_name = Some(owner);
                if let Some(detail) = detail {
                    finding.add_detail(detail);
                }
                changes.push(finding);
            } else {
                record_changes.added_count();
                if let Some(detail) = detail {
                    record_changes.add_detail(detail);
                }
            }
        }
        if record_changes.count != 0 {
            changes.push(record_changes);
        }
        changes.extend(
            self.authority_changes(previous, apex)
                .into_iter()
                .filter(|finding| finding.count != 0),
        );
        let mut push = |code, count| {
            if count > 0 {
                changes.push(Finding::new(code, count, true));
            }
        };
        if !previous.registration_skipped && !self.registration_skipped {
            if let (Some(old), Some(new)) = (&previous.registration, &self.registration) {
                for (code, changed) in new.changes(old) {
                    push(code, usize::from(changed));
                }
            } else {
                push(
                    "rdap_registration_changed",
                    usize::from(previous.registration.is_some() != self.registration.is_some()),
                );
            }
            push(
                "rdap_expiry_threshold_changed",
                usize::from(previous.expiry_threshold != self.expiry_threshold),
            );
        }
        changes
    }

    fn authority_changes(&self, previous: &Self, apex: &Name) -> [Finding; 2] {
        let mut ttl_changes = Finding::new("authoritative_ttls_changed", 0, true);
        let mut key_changes = Finding::new("dnskeys_changed", 0, true);
        let dnskey = question_key(apex, RecordType::DNSKEY);
        let empty = BTreeSet::new();
        let servers: BTreeSet<_> = previous
            .authority
            .keys()
            .chain(self.authority.keys())
            .collect();
        for server in servers {
            let before = previous.authority.get(server);
            let after = self.authority.get(server);
            let server = safe_server(server);
            if let (Some(before), Some(after)) = (before, after) {
                let mut ttl_changed = false;
                for (key, ttls) in &after.ttls {
                    if let Some(old) = before.ttls.get(key).filter(|old| *old != ttls) {
                        ttl_changed = true;
                        if let Some((owner, record_type)) = question_fields(key) {
                            ttl_changes.add_detail(Evidence::TtlChange {
                                server: server.clone(),
                                owner,
                                record_type,
                                before: old.iter().take(3).copied().collect(),
                                after: ttls.iter().take(3).copied().collect(),
                            });
                        }
                    }
                }
                if ttl_changed {
                    ttl_changes.added_count();
                }
                if before.keys == after.keys {
                    continue;
                }
            } else {
                let change = if after.is_some() {
                    AuthorityChange::Added
                } else {
                    AuthorityChange::Removed
                };
                let detail = Evidence::Authority {
                    server: server.clone(),
                    change,
                };
                ttl_changes.added_count();
                ttl_changes.add_detail(detail.clone());
                key_changes.add_detail(detail);
            }
            key_changes.added_count();
            let before = before.map_or(&empty, |server| &server.keys);
            let after = after.map_or(&empty, |server| &server.keys);
            if before != after
                && let Some(detail) = record_change(&dnskey, Some(server), before, after)
            {
                key_changes.add_detail(detail);
            }
        }
        [ttl_changes, key_changes]
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME, SOA, TXT};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn txt_chunk_and_order_are_wire_independent() -> Result<()> {
        let owner = name("_verify.example.test")?;
        let txt = |chunks: &[&str]| -> Result<Record> {
            let txt = TXT::try_new(chunks.iter().map(|chunk| chunk.as_bytes()))
                .map_err(|_| "invalid_fixture_txt")?;
            Ok(Record::from_rdata(owner.clone(), 100, RData::TXT(txt)))
        };
        let first = [txt(&["one", "two"])?, txt(&["three"])?];
        let second = [txt(&["three"])?, txt(&["onetwo"])?];
        let set = |records: &[Record]| record_set(&records.iter().collect::<Vec<_>>());
        assert_eq!(set(&first), set(&second));
        assert_ne!(set(&first), set(&[txt(&["one two"])?, txt(&["three"])?]));
        Ok(())
    }

    #[test]
    fn duplicate_free_txt_snapshot_keeps_its_serialized_form() -> Result<()> {
        let owner = name("_verify.example.test")?;
        let first = txt_record(&owner, &["one", "two"])?;
        let second = txt_record(&owner, &["three"])?;
        let snapshot = Snapshot {
            validation: Validation::Unsigned,
            records: BTreeMap::from([(
                question_key(&owner, RecordType::TXT),
                record_set(&[&first, &second]),
            )]),
            authority: BTreeMap::new(),
            registration_skipped: true,
            registration: None,
            expiry_threshold: None,
        };
        let serialized = serde_json::to_string(&snapshot).map_err(|_| "fixture_snapshot")?;
        assert_eq!(
            serialized,
            r#"{"validation":"unsigned","records":{"_verify.example.test. TXT":["6f6e6574776f","7468726565"]},"authority":{},"registration_skipped":true,"registration":null,"expiry_threshold":null}"#
        );
        Ok(())
    }

    fn txt_record(owner: &Name, chunks: &[&str]) -> Result<Record> {
        let txt = TXT::try_new(chunks.iter().map(|chunk| chunk.as_bytes()))
            .map_err(|_| "invalid_fixture_txt")?;
        Ok(Record::from_rdata(owner.clone(), 100, RData::TXT(txt)))
    }

    #[test]
    fn repeated_txt_values_keep_their_stored_form() -> Result<()> {
        let record = txt_record(&name("example.test")?, &["ab"])?;
        assert_eq!(
            record_set(&[&record; 2]),
            BTreeSet::from(["6162".to_owned(), "6162:2".to_owned()])
        );
        assert_eq!(
            record_set(&[&record; 3]),
            BTreeSet::from(["6162".to_owned(), "6162:2".to_owned(), "6162:3".to_owned()])
        );
        Ok(())
    }

    #[test]
    fn repeated_txt_value_cannot_collide_with_a_distinct_value() -> Result<()> {
        let owner = name("example.test")?;
        let record = txt_record(&owner, &["ab"])?;
        let distinct = txt_record(&owner, &["ab\x10"])?;
        let repeated = [&record; 10];
        let mut mixed = repeated;
        mixed[9] = &distinct;
        assert_ne!(record_set(&repeated), record_set(&mixed));
        Ok(())
    }

    #[test]
    fn txt_multiplicity_changes_agreement_and_drift_with_redacted_evidence() -> Result<()> {
        let apex = name("example.test")?;
        let owner = name("_verify.example.test")?;
        let kind = RecordType::TXT;
        let whole = txt_record(&owner, &["onetwo"])?;
        let chunked = txt_record(&owner, &["one", "two"])?;
        let single = record_set(&[&whole]);
        let duplicate = record_set(&[&whole, &chunked]);
        assert_ne!(single, duplicate);

        let mut reply = Message::response(0, OpCode::Query);
        reply.add_answer(whole);
        let recursive = AnswerData::read(&reply, &owner, kind)?;
        reply.add_answer(chunked);
        assert!(AnswerData::read(&reply, &owner, kind)? != recursive);
        assert_eq!(
            authoritative_values(&reply, &apex, &owner, kind, &recursive).err(),
            Some("authoritative_sources_disagree")
        );

        let snapshot = |values| Snapshot {
            validation: Validation::Unsigned,
            records: BTreeMap::from([(question_key(&owner, kind), values)]),
            authority: BTreeMap::new(),
            registration_skipped: true,
            registration: None,
            expiry_threshold: None,
        };
        let before = snapshot(single);
        let after = snapshot(duplicate);
        for (changes, counts) in [
            (after.changes(&before, &apex), (0, 1)),
            (before.changes(&after, &apex), (1, 0)),
        ] {
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].code, "dns_record_sets_changed");
            assert!(changes[0].drift);
            let public = serde_json::to_value(&changes[0]).map_err(|_| "fixture_report")?;
            assert_eq!(
                public["details"],
                serde_json::json!([{
                    "kind": "record_change", "owner": "_verify.example.test", "record_type": "TXT",
                    "before": {"count": counts.0}, "after": {"count": counts.1},
                }])
            );
        }
        Ok(())
    }

    #[test]
    fn txt_multiplicity_counts_every_record_up_to_the_message_limit() -> Result<()> {
        use wire::MAX_ANSWERS;

        let record = txt_record(&name("example.test")?, &["onetwo"])?;
        let records = [&record; MAX_ANSWERS];
        let full = record_set(&records);
        let shorter = record_set(&records[..MAX_ANSWERS - 1]);
        assert_eq!(full.len(), MAX_ANSWERS);
        assert_eq!(shorter.len(), MAX_ANSWERS - 1);
        assert_eq!(full.difference(&shorter).count(), 1);
        let summary = record_values("TXT", full.iter());
        let expected_count = u32::try_from(MAX_ANSWERS).map_err(|_| "fixture_answer_limit")?;
        assert_eq!(summary.count, expected_count);
        assert!(summary.values.is_empty());
        Ok(())
    }

    const CHILD: &str = "app.nested.example.test";

    fn negative(zone: &Name, code: ResponseCode) -> Message {
        let mut message = Message::response(0, OpCode::Query);
        message.metadata.response_code = code;
        let soa = SOA::new(zone.clone(), zone.clone(), 1, 3600, 600, 86_400, 60);
        message.add_authority(Record::from_rdata(zone.clone(), 60, RData::SOA(soa)));
        message
    }

    #[derive(Clone, Copy)]
    enum ChildReply {
        Alias(&'static str),
        NoData,
        Addresses,
        Missing,
        Torn,
    }

    async fn child_snapshot(reply: ChildReply, split_apex_a: bool) -> Result<Snapshot> {
        use crate::net::DOH_PROVIDERS;
        use crate::test_http::{Fixture, Request};
        let apex = name("example.test")?;
        let domain: Domain = toml::from_str(&format!(
            "name = 'example.test'\nrdap_base = 'https://rdap.test/'\nsubdomains = ['{CHILD}']\ntxt_names = ['{CHILD}']"
        )).map_err(|_| "fixture_domain")?;
        let fixture = Fixture::start(
            &DOH_PROVIDERS.map(|provider| provider.host),
            move |request| {
                let query = Message::from_vec(&request.body).map_err(|_| "fixture_query")?;
                let question = query.queries.first().ok_or("fixture_question")?;
                let mut message = negative(&name("example.test")?, ResponseCode::NoError);
                if split_apex_a
                    && question.name() == &name("example.test")?
                    && question.query_type() == RecordType::A
                {
                    let provider = DOH_PROVIDERS
                        .iter()
                        .position(|provider| provider.host == request.host)
                        .ok_or("fixture_provider")?;
                    let suffix = u8::try_from(provider + 1).map_err(|_| "fixture_provider")?;
                    message.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::A(A::new(192, 0, 2, suffix)),
                    ));
                }
                if question.name() == &name(CHILD)? {
                    match reply {
                        ChildReply::Alias(target) if question.query_type() == RecordType::CNAME => {
                            message.add_answer(Record::from_rdata(
                                name(CHILD)?,
                                120,
                                RData::CNAME(CNAME(name(target)?)),
                            ));
                        }
                        ChildReply::Alias(_) => {
                            message.metadata.response_code = ResponseCode::ServFail
                        }
                        ChildReply::Addresses if question.query_type() == RecordType::A => {
                            message.add_answer(Record::from_rdata(
                                name(CHILD)?,
                                120,
                                RData::A(A::new(192, 0, 2, 5)),
                            ));
                        }
                        ChildReply::Addresses if question.query_type() == RecordType::AAAA => {
                            message.add_answer(Record::from_rdata(
                                name(CHILD)?,
                                120,
                                RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5)),
                            ));
                        }
                        ChildReply::Missing => {
                            message.metadata.response_code = ResponseCode::NXDomain
                        }
                        ChildReply::Torn if question.query_type() != RecordType::CNAME => {
                            message.metadata.response_code = ResponseCode::NXDomain;
                        }
                        _ => {}
                    }
                }
                message.metadata.id = query.metadata.id;
                message.metadata.recursion_available = true;
                message.add_query(question.clone());
                Ok(Request::response(
                    "200 OK",
                    "Content-Type: application/dns-message\r\n",
                    &message.to_vec().map_err(|_| "fixture_response")?,
                ))
            },
        )
        .await?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let Recursive {
            records: answers,
            inferred,
            apex_a_gap,
            ..
        } = fixture
            .run(async {
                Ok(recursive_records(
                    Resolver::new(&fixture.client, deadline),
                    &apex,
                    &domain,
                    Validation::Unsigned,
                )
                .await?)
            })
            .await?;
        assert_eq!(apex_a_gap.is_some(), split_apex_a);
        let child = name(CHILD)?;
        let observed: BTreeSet<_> = answers
            .keys()
            .filter(|(owner, _)| owner == &child)
            .map(|(_, kind)| *kind)
            .collect();
        let all = BTreeSet::from([
            RecordType::A,
            RecordType::AAAA,
            RecordType::CNAME,
            RecordType::TXT,
        ]);
        if matches!(reply, ChildReply::NoData | ChildReply::Addresses) {
            assert_eq!(observed, all);
        } else {
            assert_eq!(observed, BTreeSet::from([RecordType::CNAME]));
        }
        let records = values(answers, inferred);
        for (kind, address) in [
            (RecordType::A, "192.0.2.5"),
            (RecordType::AAAA, "2001:db8::5"),
            (RecordType::TXT, ""),
        ] {
            let expected = if matches!(reply, ChildReply::Addresses) && kind != RecordType::TXT {
                BTreeSet::from([address.to_owned()])
            } else {
                BTreeSet::new()
            };
            assert_eq!(records.get(&question_key(&child, kind)), Some(&expected));
        }
        Ok(Snapshot {
            validation: Validation::Unsigned,
            records,
            authority: BTreeMap::new(),
            registration_skipped: false,
            registration: None,
            expiry_threshold: None,
        })
    }

    #[tokio::test]
    async fn configured_child_cname_is_independent_of_its_target_and_config_changes() -> Result<()>
    {
        let apex = name("example.test")?;
        let baseline = child_snapshot(ChildReply::Alias("Missing.other-zone.test"), false).await?;
        let retargeted =
            child_snapshot(ChildReply::Alias("replacement.other-zone.test"), true).await?;
        assert!(
            !retargeted
                .records
                .contains_key(&question_key(&apex, RecordType::A))
        );
        let changes = retargeted.changes(&baseline, &apex);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].code, "dns_cname_changed");
        assert_eq!(changes[0].record_name.as_deref(), Some(CHILD));
        let change = serde_json::to_value(&changes[0]).map_err(|_| "fixture_json")?;
        assert_eq!(
            change["details"][0]["before"]["values"][0]["host"],
            "missing.other-zone.test"
        );
        assert_eq!(
            change["details"][0]["after"]["values"][0]["host"],
            "replacement.other-zone.test"
        );
        let direct = child_snapshot(ChildReply::Addresses, false).await?;
        let changes = direct.changes(&baseline, &apex);
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0].code, "dns_cname_removed");
        assert_eq!(changes[1].code, "dns_record_sets_changed");
        assert_eq!(changes[1].count, 2);
        for reply in [ChildReply::NoData, ChildReply::Missing] {
            let current = child_snapshot(reply, false).await?;
            assert_eq!(current.changes(&baseline, &apex), &changes[..1]);
            assert!(current.changes(&current, &apex).is_empty());
        }
        assert_eq!(
            child_snapshot(ChildReply::Torn, false).await.err(),
            Some("dns_inconsistent_child_cname")
        );

        let mut legacy = serde_json::to_value(&baseline).map_err(|_| "fixture_snapshot")?;
        let records = legacy["records"]
            .as_object_mut()
            .ok_or("fixture_snapshot")?;
        records.retain(|key, _| !key.starts_with(CHILD) || key.ends_with(" TXT"));
        let legacy = serde_json::from_value(legacy).map_err(|_| "fixture_snapshot")?;
        assert!(baseline.changes(&legacy, &apex).is_empty());
        assert!(legacy.changes(&baseline, &apex).is_empty());
        Ok(())
    }

    #[test]
    fn apex_a_coverage_loss_preserves_its_baseline_and_journals_child_drift() -> Result<()> {
        use crate::config::Check;
        use crate::state::{Store, Update};

        let apex = name("example.test")?;
        let apex_a = question_key(&apex, RecordType::A);
        let child_cname = question_key(&name(CHILD)?, RecordType::CNAME);
        let server = "ns.example.test.";
        let previous = serde_json::json!({
            "validation": "authenticated",
            "records": {&apex_a: ["192.0.2.1"], &child_cname: ["old.test."]},
            "authority": {server: {"ttls": {&apex_a: [60], &child_cname: [120]}, "keys": []}},
            "registration_skipped": true,
            "registration": null,
            "expiry_threshold": null,
        });
        let db = tempfile::tempdir().map_err(|_| "fixture_database")?;
        let store = Store::open(&db.path().join("state.sqlite"))?;
        let persist = |reading: &Observation, previous, at| {
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some("example.test"),
                    at,
                    previous,
                    snapshot: reading.snapshot.as_ref(),
                    findings: &reading.findings,
                    errors: &reading.errors,
                })
                .recorded
        };
        let snapshot = serde_json::from_value(previous).map_err(|_| "fixture_snapshot")?;
        persist(
            &Observation {
                snapshot: Some(snapshot),
                ..Observation::default()
            },
            None,
            1,
        )?;
        let (revision, old) = store.snapshot::<Snapshot>(Check::Dns, "example.test")?;
        let old = old.ok_or("fixture_snapshot")?;
        let mut sampled = serde_json::json!({
            "validation": "authenticated",
            "records": {&child_cname: ["new.test."]},
            "authority": {server: {"ttls": {&child_cname: [120]}, "keys": []}},
            "registration_skipped": true,
            "registration": null,
            "expiry_threshold": null,
        });
        let mut reading = Observation::default();
        let snapshot = serde_json::from_value(sampled.clone()).map_err(|_| "fixture_snapshot")?;
        reading.complete(snapshot, Some(&old), &apex, true, true);
        assert_eq!(reading.errors, ["dns_apex_a_sources_disagree"]);
        assert_eq!(reading.findings.len(), 1);
        let changed = reading.findings[0].clone();
        assert_eq!(changed.code, "dns_cname_changed");
        assert_eq!(changed.record_name.as_deref(), Some(CHILD));
        persist(&reading, revision, 2)?;

        let (revision, saved) = store.snapshot::<Snapshot>(Check::Dns, "example.test")?;
        let saved = saved.ok_or("fixture_snapshot")?;
        assert_eq!(revision, Some(2));
        assert_eq!(saved.records.get(&apex_a), old.records.get(&apex_a));
        assert_eq!(saved.authority[server].ttls[&apex_a], BTreeSet::from([60]));
        assert_eq!(
            saved.records[&child_cname],
            BTreeSet::from(["new.test.".to_owned()])
        );
        let events = store.events()?;
        assert_eq!(events.len(), 2);
        assert!(events[0].coverage_error);
        assert_eq!(events[0].finding.code, "dns_apex_a_sources_disagree");
        assert_eq!(events[1].finding, changed);
        assert_eq!(events[1].drift_revision, Some(1));

        let mut first = Observation::default();
        let snapshot = serde_json::from_value(sampled.clone()).map_err(|_| "fixture_snapshot")?;
        first.complete(snapshot, None, &apex, true, true);
        assert!(
            !first
                .snapshot
                .ok_or("fixture_snapshot")?
                .records
                .contains_key(&apex_a)
        );
        assert_eq!(first.errors, ["dns_apex_a_sources_disagree"]);

        sampled["records"][&apex_a] = serde_json::json!(["192.0.2.2"]);
        sampled["authority"][server]["ttls"][&apex_a] = serde_json::json!([30]);
        let snapshot = serde_json::from_value(sampled).map_err(|_| "fixture_snapshot")?;
        let mut recovered = Observation::default();
        recovered.complete(snapshot, Some(&saved), &apex, false, true);
        assert!(recovered.errors.is_empty());
        assert_eq!(recovered.findings.len(), 2);
        assert_eq!(recovered.findings[0].code, "dns_record_sets_changed");
        assert_eq!(recovered.findings[0].count, 1);
        assert_eq!(recovered.findings[1].code, "authoritative_ttls_changed");
        assert_eq!(recovered.findings[1].count, 1);
        Ok(())
    }

    #[test]
    fn registration_coverage_changes_preserve_dns_history() -> Result<()> {
        let apex = name("example.test")?;
        let legacy = serde_json::json!({
            "validation": "authenticated", "records": {"example.test. A": ["192.0.2.1"]},
            "authority": {},
            "registration": {"events": [{"action": "expiration", "instant": [1800000000, 0]}]},
            "expiry_threshold": "rdap_expires_90d"
        });
        let approved: Snapshot = serde_json::from_value(legacy).map_err(|_| "fixture_snapshot")?;
        assert!(!approved.registration_skipped);
        let mut current = Snapshot {
            validation: approved.validation,
            records: approved.records.clone(),
            authority: BTreeMap::new(),
            registration_skipped: true,
            registration: None,
            expiry_threshold: None,
        };
        assert!(current.changes(&approved, &apex).is_empty());
        assert!(approved.changes(&current, &apex).is_empty());
        current.records.insert(
            question_key(&apex, RecordType::A),
            BTreeSet::from(["192.0.2.2".to_owned()]),
        );
        let changes = current.changes(&approved, &apex);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].code, "dns_record_sets_changed");
        assert_eq!(changes[0].count, 1);
        Ok(())
    }

    async fn sample_registration(approval: &str, live: &str) -> Result<Result<rdap::Observation>> {
        use crate::test_http::{Fixture, Request};

        let live = live.as_bytes().to_vec();
        let fixture = Fixture::start(&["registry.test"], move |request| {
            assert!(request.authorization.is_none());
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/rdap+json\r\n",
                &live,
            ))
        })
        .await?;
        let temp = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = temp.path().join("approved.json");
        std::fs::write(&path, approval).map_err(|_| "fixture_approval")?;
        let mut domain: Domain =
            toml::from_str("name = 'example.test'\nrdap_base = 'https://registry.test/'")
                .map_err(|_| "fixture_domain")?;
        domain.rdap_approval = Some(path);
        let deadline = Instant::now() + Duration::from_secs(3);
        fixture
            .run(async { Ok(rdap::observe(&fixture.client, &domain, deadline).await) })
            .await
    }

    #[tokio::test]
    async fn observe_reports_dns_record_drift_when_registration_lookup_fails() -> Result<()> {
        use crate::net::DOH_PROVIDERS;
        use crate::test_http::{Fixture, Request};

        let previous: Snapshot = serde_json::from_value(serde_json::json!({
            "validation": "unsigned",
            "records": {
                "example.test. A": ["192.0.2.1"],
                "example.test. MX": ["10 mx.example.test."],
                "example.test. NS": ["ns.example.test."]
            },
            "authority": {},
            "registration": {"nameservers": ["ns.example.test"]},
            "expiry_threshold": null,
        }))
        .map_err(|_| "fixture_snapshot")?;
        let temp = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let approval = temp.path().join("approved.json");
        std::fs::write(
            &approval,
            br#"{"objectClassName":"domain","ldhName":"example.test"}"#,
        )
        .map_err(|_| "fixture_approval")?;
        let mut domain: Domain =
            toml::from_str("name = 'example.test'\nrdap_base = 'https://registry.test/'")
                .map_err(|_| "fixture_domain")?;
        domain.rdap_approval = Some(approval);

        let apex = name("example.test")?;
        let mut hosts = DOH_PROVIDERS.map(|provider| provider.host).to_vec();
        hosts.push("registry.test");
        let fixture = Fixture::start(&hosts, move |request| {
            if request.host == "registry.test" {
                return Ok(Request::response(
                    "200 OK",
                    "Content-Type: application/rdap+json\r\n",
                    b"{",
                ));
            }
            let query = Message::from_vec(&request.body).map_err(|_| "fixture_query")?;
            let question = query.queries.first().ok_or("fixture_question")?;
            let mut response = negative(&apex, ResponseCode::NXDomain);
            response.metadata.id = query.metadata.id;
            response.metadata.recursion_available = true;
            response.add_query(question.clone());
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/dns-message\r\n",
                &response.to_vec().map_err(|_| "fixture_response")?,
            ))
        })
        .await?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let observation = fixture
            .run(async {
                Ok(observe(
                    &fixture.client,
                    &domain,
                    Some(&previous),
                    1_800_000_000,
                    deadline,
                )
                .await)
            })
            .await?;

        assert_eq!(observation.errors, ["rdap_invalid_json"]);
        assert!(observation.snapshot.is_none());
        let findings: Vec<_> = observation
            .findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.count, finding.drift))
            .collect();
        assert_eq!(
            findings,
            [
                ("dns_zone_absent", 1, true),
                ("dns_record_sets_changed", 3, true)
            ]
        );
        Ok(())
    }

    #[test]
    fn failed_registration_prevents_snapshot_without_recorded_errors() -> Result<()> {
        let apex = name("example.test")?;
        let now = 1_800_000_000;
        let mut observation = Observation::default();
        let registration = observation.record_registration(Err("rdap_invalid_json"), now);
        observation.errors.clear();
        observation.record_collected(
            Collected {
                records: BTreeMap::new(),
                authority: BTreeMap::new(),
                apex_a_gap: None,
            },
            registration,
            Validation::Absent,
            None,
            &apex,
            now,
        );
        assert!(observation.errors.is_empty());
        assert!(observation.snapshot.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn registration_failures_preserve_corroborated_dns_findings() -> Result<()> {
        const REGISTRATION: &str = r#"{
            "objectClassName":"domain", "ldhName":"example.test",
            "nameservers":[{"ldhName":"ns1.example.test"},{"ldhName":"ns2.example.test"}],
            "events":[{"eventAction":"expiration","eventDate":"2030-02-01T00:00:00Z"}]
        }"#;
        let apex = name("example.test")?;
        let mx = question_key(&apex, RecordType::MX);
        let child_cname = question_key(&name(CHILD)?, RecordType::CNAME);
        let ns = question_key(&apex, RecordType::NS);
        let ds = question_key(&apex, RecordType::DS);
        let server = "ns1.example.test.";
        let authority = |ttl, key: &str| {
            BTreeMap::from([(
                server.to_owned(),
                Authoritative {
                    ttls: BTreeMap::from([(mx.clone(), BTreeSet::from([ttl]))]),
                    keys: BTreeSet::from([key.to_owned()]),
                },
            )])
        };
        let previous: Snapshot = serde_json::from_value(serde_json::json!({
            "validation": "authenticated",
            "records": {&mx: ["10 old.example.test."], &child_cname: ["old.test."],
                &ns: [server, "ns3.example.test."]},
            "authority": authority(60, "old key"),
            "registration": {"nameservers": ["ns1.example.test", "ns3.example.test"]},
            "expiry_threshold": "rdap_expires_90d",
        }))
        .map_err(|_| "fixture_snapshot")?;

        for (live, error, retained_finding) in [
            ("{", "rdap_invalid_json", None),
            (REGISTRATION, "rdap_dns_disagree", None),
            (
                r#"{"objectClassName":"domain","ldhName":"example.test"}"#,
                "rdap_approval_mismatch",
                Some("rdap_approval_mismatch"),
            ),
        ] {
            for changed in [false, true] {
                let registration = sample_registration(REGISTRATION, live).await?;
                let mut records = previous.records.clone();
                records.insert(ds.clone(), BTreeSet::new());
                if changed {
                    records.insert(
                        mx.clone(),
                        BTreeSet::from(["10 new.example.test.".to_owned()]),
                    );
                }
                let collected = Collected {
                    records,
                    authority: authority(60, "old key"),
                    apex_a_gap: None,
                };
                let now = 1_800_000_000;
                let mut observation = Observation::default();
                let registration = observation.record_registration(registration, now);
                observation.record_collected(
                    collected,
                    registration,
                    previous.validation,
                    Some(&previous),
                    &apex,
                    now,
                );
                assert_eq!(observation.errors, [error]);
                assert!(observation.snapshot.is_none());
                let expected: Vec<_> = retained_finding
                    .into_iter()
                    .chain(changed.then_some("dns_record_sets_changed"))
                    .collect();
                let codes: Vec<_> = observation
                    .findings
                    .iter()
                    .map(|finding| finding.code.as_str())
                    .collect();
                assert_eq!(codes, expected);
                assert!(observation.findings.iter().all(|finding| finding.drift));
            }
        }

        for (aliases, cname_code) in [
            (
                BTreeSet::from(["new.test.".to_owned()]),
                "dns_cname_changed",
            ),
            (BTreeSet::new(), "dns_cname_removed"),
        ] {
            let mut records = previous.records.clone();
            records.insert(child_cname.clone(), aliases);
            let collected = Collected {
                records,
                authority: authority(120, "new key"),
                apex_a_gap: Some(LookupFailure::new(
                    &apex,
                    RecordType::A,
                    "dns_apex_a_sources_disagree",
                )),
            };
            let registration = sample_registration(REGISTRATION, "{").await?;
            let now = 1_800_000_000;
            let mut observation = Observation::default();
            let registration = observation.record_registration(registration, now);
            observation.record_collected(
                collected,
                registration,
                previous.validation,
                Some(&previous),
                &apex,
                now,
            );
            assert_eq!(
                observation.errors,
                ["rdap_invalid_json", "dns_apex_a_sources_disagree"]
            );
            assert!(observation.snapshot.is_none());
            let [cname, ttl, keys, gap] = observation.findings.as_slice() else {
                return Err("fixture_expected_findings");
            };
            assert_eq!(cname.code, cname_code);
            assert_eq!(cname.record_name.as_deref(), Some(CHILD));
            assert_eq!(ttl.code, "authoritative_ttls_changed");
            assert_eq!(keys.code, "dnskeys_changed");
            assert!(cname.drift && ttl.drift && keys.drift);
            assert_eq!(gap.code, "dns_apex_a_sources_disagree");
        }
        Ok(())
    }

    #[tokio::test]
    async fn dns_tracks_ds_unless_registry_ds_data_is_compared() -> Result<()> {
        let apex = name("example.test")?;
        let ds = question_key(&apex, RecordType::DS);
        let initial = "42 13 2 ABCD";
        let changed = "42 13 2 ABCE";
        let poll = |registration, previous: Option<&Snapshot>, ds_value: &str| {
            let collected = Collected {
                records: BTreeMap::from([
                    (
                        question_key(&apex, RecordType::NS),
                        BTreeSet::from(["ns.example.test.".to_owned()]),
                    ),
                    (ds.clone(), BTreeSet::from([ds_value.to_owned()])),
                ]),
                authority: BTreeMap::new(),
                apex_a_gap: None,
            };
            let now = 1_800_000_000;
            let mut observation = Observation::default();
            let registration = observation.record_registration(registration, now);
            observation.record_collected(
                collected,
                registration,
                Validation::Authenticated,
                previous,
                &apex,
                now,
            );
            observation
        };
        let registration = r#"{
            "objectClassName":"domain","ldhName":"example.test",
            "events":[{"eventAction":"expiration","eventDate":"2030-02-01T00:00:00Z"}]
        }"#;
        for secure_dns in [
            None,
            Some(serde_json::json!({"delegationSigned": true})),
            Some(
                serde_json::json!({"keyData": [{"flags": 257, "protocol": 3, "algorithm": 13, "publicKey": "YWJj"}]}),
            ),
        ] {
            let mut body: serde_json::Value =
                serde_json::from_str(registration).map_err(|_| "fixture_registration")?;
            if let Some(secure_dns) = secure_dns {
                body["secureDNS"] = secure_dns;
            }
            let body = body.to_string();
            let registered = match sample_registration(&body, &body).await?? {
                rdap::Observation::Registered(registered) => registered,
                _ => return Err("fixture_registered"),
            };
            let reading = || Ok(rdap::Observation::Registered(registered.clone()));
            let first = poll(reading(), None, initial);
            assert!(first.errors.is_empty() && first.findings.is_empty());
            let mut baseline = first.snapshot.ok_or("fixture_snapshot")?;
            assert_eq!(baseline.records[&ds], BTreeSet::from([initial.to_owned()]));

            let second = poll(reading(), Some(&baseline), changed);
            assert!(second.errors.is_empty());
            assert_eq!(second.findings.len(), 1);
            assert_eq!(second.findings[0].code, "dns_record_sets_changed");
            assert!(second.findings[0].drift);
            assert_eq!(
                second.snapshot.ok_or("fixture_snapshot")?.records[&ds],
                BTreeSet::from([changed.to_owned()])
            );

            baseline.records.remove(&ds);
            let upgraded = poll(reading(), Some(&baseline), changed);
            assert!(upgraded.errors.is_empty() && upgraded.findings.is_empty());
            assert_eq!(
                upgraded.snapshot.ok_or("fixture_snapshot")?.records[&ds],
                BTreeSet::from([changed.to_owned()])
            );
        }

        let published = r#"{
            "objectClassName":"domain","ldhName":"example.test",
            "secureDNS":{"dsData":[{"keyTag":42,"algorithm":13,"digestType":2,"digest":"abcd"}]},
            "events":[{"eventAction":"expiration","eventDate":"2030-02-01T00:00:00Z"}]
        }"#;
        let first = poll(
            sample_registration(published, published).await?,
            None,
            initial,
        );
        assert!(first.errors.is_empty() && first.findings.is_empty());
        let baseline = first.snapshot.ok_or("fixture_snapshot")?;
        assert!(!baseline.records.contains_key(&ds));
        let second = poll(
            sample_registration(published, published).await?,
            Some(&baseline),
            changed,
        );
        assert_eq!(second.errors, ["rdap_dns_disagree"]);
        assert!(second.snapshot.is_none());
        Ok(())
    }

    #[test]
    fn dns_revision_exports_caa_ttl_and_key_diffs_with_private_values_redacted() -> Result<()> {
        use crate::config::Check;
        use crate::state::{Store, Update};

        let apex = name("example.test")?;
        let caa = |issuer: &str| {
            format!(
                "0 issue {}",
                hex::encode(format!("{issuer}; accounturi=sentinel-opaque"))
            )
        };
        let make_snapshot = |issuer: &str, ttl: u32, txt: &str, key: &str| -> Result<Snapshot> {
            serde_json::from_value(serde_json::json!({
                "validation": "authenticated",
                "records": {"example.test. CAA": [caa(issuer)], "_site.example.test. TXT": [hex::encode(txt)]},
                "authority": {"ns.provider.test.": {"ttls": {"example.test. CAA": [ttl]}, "keys": [key]}},
                "registration_skipped": true, "registration": null, "expiry_threshold": null,
            })).map_err(|_| "fixture_snapshot")
        };
        let before = make_snapshot(
            "old-issuer.test",
            300,
            "sentinel-old@generic.test",
            "257 3 15 sentinel-key-before",
        )?;
        let after = make_snapshot(
            "new-issuer.test",
            60,
            "sentinel-new@generic.test",
            "257 3 15 sentinel-key-after",
        )?;
        let findings = after.changes(&before, &apex);
        let dir = tempfile::tempdir().map_err(|_| "fixture_database")?;
        let store = Store::open(&dir.path().join("state.sqlite"))?;
        store
            .record_poll(Update {
                target: None,
                check: Check::Dns,
                host: Some("example.test"),
                at: 7,
                previous: None,
                snapshot: Some(&after),
                findings: &findings,
                errors: &[],
            })
            .recorded?;
        let exported = serde_json::to_value(store.events()?).map_err(|_| "fixture_report")?;
        let events = exported.as_array().ok_or("fixture_events")?;
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|event| event["drift_revision"] == 1));
        let keys = &events[0]["finding"]["details"][0];
        assert_eq!(keys["record_type"], "DNSKEY");
        assert_eq!(keys["server"], "ns.provider.test");
        assert_eq!(
            keys["before"]["values"][0]["sha256"],
            crate::edge::sha256(b"257 3 15 sentinel-key-before")
        );
        assert_eq!(
            keys["after"]["values"][0]["sha256"],
            crate::edge::sha256(b"257 3 15 sentinel-key-after")
        );
        assert_eq!(
            events[1]["finding"]["details"][0],
            serde_json::json!({
                "kind":"ttl_change", "server":"ns.provider.test", "owner":"example.test",
                "record_type":"CAA", "before":[300], "after":[60]
            })
        );
        let differences = events[2]["finding"]["details"]
            .as_array()
            .ok_or("fixture_differences")?;
        let caa = differences
            .iter()
            .find(|detail| detail["record_type"] == "CAA")
            .ok_or("fixture_caa")?;
        assert_eq!(caa["owner"], "example.test");
        assert_eq!(caa["before"]["values"][0]["caa"]["tag"], "issue");
        assert_eq!(
            caa["before"]["values"][0]["caa"]["issuer"],
            "old-issuer.test"
        );
        assert_eq!(
            caa["after"]["values"][0]["caa"]["issuer"],
            "new-issuer.test"
        );
        let txt = differences
            .iter()
            .find(|detail| detail["record_type"] == "TXT")
            .ok_or("fixture_txt")?;
        assert_eq!(txt["owner"], "_site.example.test");
        assert_eq!(txt["before"], serde_json::json!({"count":1}));
        assert_eq!(txt["after"], serde_json::json!({"count":1}));
        let reverted =
            serde_json::to_value(before.changes(&after, &apex)).map_err(|_| "fixture_report")?;
        assert_eq!(reverted[1]["details"][0]["before"], serde_json::json!([60]));
        assert_eq!(reverted[1]["details"][0]["after"], serde_json::json!([300]));
        let serialized = exported.to_string();
        assert!(!serialized.contains("sentinel"));
        assert!(!serialized.contains(&hex::encode("sentinel")));
        Ok(())
    }

    #[test]
    fn disagreement_identifies_authorities_and_their_sampled_ttls() -> Result<()> {
        let apex = name("example.test")?;
        let key = question_key(&apex, RecordType::CAA);
        let sample = |ttl| Authoritative {
            ttls: BTreeMap::from([(key.clone(), BTreeSet::from([ttl]))]),
            keys: BTreeSet::new(),
        };
        let fault = authority_disagreement(
            &apex,
            "first.provider.test.",
            &sample(30),
            "second.provider.test.",
            &sample(60),
        );
        assert_eq!(fault.code, "authoritative_sources_disagree");
        assert_eq!(fault.evidence.owner, "example.test");
        assert_eq!(fault.evidence.record_type, "CAA");
        assert_eq!(fault.evidence.sources[0].server, "first.provider.test");
        assert_eq!(fault.evidence.sources[0].ttls, [30]);
        assert_eq!(fault.evidence.sources[1].server, "second.provider.test");
        assert_eq!(fault.evidence.sources[1].ttls, [60]);
        Ok(())
    }

    #[tokio::test]
    async fn authoritative_timeout_identifies_the_question_and_server() -> Result<()> {
        let apex = name("example.test")?;
        let server = name("ns.provider.test")?;
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "fixture_bind")?;
        let address = listener.local_addr().map_err(|_| "fixture_address")?;
        let deadline = Instant::now() + Duration::from_millis(30);
        let question = (apex.clone(), RecordType::CAA);
        let expected = Answers::new();
        let failure = sample_server(address, &server, &apex, &[question], &expected, deadline)
            .await
            .err()
            .ok_or("fixture_timeout")?;
        assert_eq!(failure.code, "authoritative_tcp_timeout");
        assert_eq!(failure.evidence.owner, "example.test");
        assert_eq!(failure.evidence.record_type, "CAA");
        assert_eq!(failure.evidence.sources[0].server, "ns.provider.test");
        assert_eq!(failure.evidence.sources[0].address, Some(address.ip()));
        Ok(())
    }

    #[test]
    fn child_removal_requires_the_expected_zone_and_agreement_with_recursive_dns() -> Result<()> {
        let apex = name("example.test")?;
        let child = name(CHILD)?;
        let kind = RecordType::CNAME;
        let mut alias = Message::response(0, OpCode::Query);
        let target = name("cdn.test")?;
        alias.add_answer(Record::from_rdata(
            child.clone(),
            60,
            RData::CNAME(CNAME(target.clone())),
        ));
        alias.add_answer(Record::from_rdata(
            target,
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        let previous = AnswerData::read(&alias, &child, kind)?;
        for code in [ResponseCode::NoError, ResponseCode::NXDomain] {
            let absent = negative(&apex, code);
            let recursive = AnswerData::read(&absent, &child, kind)?;
            assert!(
                authoritative_values(&absent, &apex, &child, kind, &recursive)?
                    .1
                    .is_empty()
            );
            assert_eq!(
                authoritative_values(&absent, &apex, &child, kind, &previous).err(),
                Some("authoritative_sources_disagree")
            );
            assert_eq!(
                authoritative_values(&alias, &apex, &child, kind, &recursive).err(),
                Some("authoritative_sources_disagree")
            );
            let parent = negative(&name("test")?, code);
            assert_eq!(
                authoritative_values(&parent, &apex, &child, kind, &recursive).err(),
                Some("dns_missing_negative_proof")
            );
            let mut unproved = absent;
            unproved.authorities.clear();
            assert_eq!(
                AnswerData::read(&unproved, &child, kind).err(),
                Some("dns_missing_negative_proof")
            );
        }
        alias.add_answer(Record::from_rdata(
            child.clone(),
            60,
            RData::A(A::new(192, 0, 2, 2)),
        ));
        assert_eq!(
            AnswerData::read(&alias, &child, kind).err(),
            Some("dns_inconsistent_answer")
        );
        Ok(())
    }

    #[test]
    fn authority_batches_share_the_remaining_domain_deadline() {
        let now = Instant::now();
        let deadline = now + DOMAIN_BUDGET;
        assert_eq!(
            sample_deadline(16, now, deadline),
            now + Duration::from_secs(8)
        );
        assert_eq!(
            sample_deadline(17, now, deadline),
            now + Duration::from_secs(10)
        );
        assert_eq!(sample_deadline(88, now, deadline), deadline);
        assert_eq!(
            sample_deadline(16, deadline - Duration::from_secs(1), deadline),
            deadline
        );
    }

    #[test]
    fn authority_cannot_direct_probes_to_internal_addresses() -> Result<()> {
        let records = [
            RData::A(A::new(127, 0, 0, 1)),
            RData::A(A::new(169, 254, 169, 254)),
            RData::A(A::new(8, 8, 8, 8)),
        ];
        let public = "8.8.8.8:53".parse().map_err(|_| "fixture_public_address")?;
        assert_eq!(
            public_nameserver_addresses(&records).collect::<Vec<_>>(),
            [public]
        );
        assert_eq!(public_nameserver_addresses(&records[..2]).next(), None);
        Ok(())
    }

    async fn sample_records(
        apex: &Name,
        replies: &[Record],
        recursive: &[Record],
    ) -> Result<Authoritative> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "fixture_bind")?;
        let address = listener.local_addr().map_err(|_| "fixture_address")?;
        let server = async {
            let mut sockets = Vec::new();
            for _ in recursive {
                let (mut socket, _) = listener.accept().await.map_err(|_| "fixture_accept")?;
                let size = socket.read_u16().await.map_err(|_| "fixture_read")?;
                let mut bytes = vec![0; usize::from(size)];
                socket
                    .read_exact(&mut bytes)
                    .await
                    .map_err(|_| "fixture_read")?;
                let query = Message::from_vec(&bytes).map_err(|_| "fixture_query")?;
                let question = query.queries.first().ok_or("fixture_question")?;
                let record = replies
                    .iter()
                    .find(|record| {
                        &record.name == question.name()
                            && record.record_type() == question.query_type()
                    })
                    .ok_or("fixture_answer")?;
                let mut answer = Message::response(query.metadata.id, OpCode::Query);
                answer.metadata.authoritative = true;
                answer.add_query(question.clone());
                answer.add_answer(record.clone());
                let bytes = answer.to_vec().map_err(|_| "fixture_answer")?;
                let size = u16::try_from(bytes.len()).map_err(|_| "fixture_frame")?;
                socket.write_u16(size).await.map_err(|_| "fixture_write")?;
                socket
                    .write_all(&bytes)
                    .await
                    .map_err(|_| "fixture_write")?;
                sockets.push(socket);
            }
            Ok::<_, &'static str>(())
        };
        let questions: Vec<_> = recursive
            .iter()
            .map(|record| (record.name.clone(), record.record_type()))
            .collect();
        let deadline = Instant::now() + Duration::from_secs(2);
        let expected = questions
            .iter()
            .zip(recursive)
            .map(|(question, record)| {
                (
                    question.clone(),
                    AnswerData {
                        code: ResponseCode::NoError,
                        alias: None,
                        values: record_set(&[record]),
                    },
                )
            })
            .collect();
        let (server, sampled) = tokio::time::timeout_at(deadline, async {
            tokio::join!(
                server,
                sample_server(address, apex, apex, &questions, &expected, deadline)
            )
        })
        .await
        .map_err(|_| "fixture_deadline")?;
        server?;
        Ok(sampled?.0)
    }

    #[tokio::test]
    async fn authority_that_replies_once_per_connection_is_observable() -> Result<()> {
        let apex = name("example.test")?;
        let txt =
            TXT::try_new(std::iter::once(b"verified".as_slice())).map_err(|_| "fixture_txt")?;
        let records = [
            Record::from_rdata(apex.clone(), 123, RData::TXT(txt.clone())),
            Record::from_rdata(name("_label.example.test")?, 234, RData::TXT(txt)),
        ];
        assert_eq!(
            sample_records(&apex, &records, &records).await?.ttls,
            BTreeMap::from([
                ("example.test. TXT".to_owned(), BTreeSet::from([123])),
                ("_label.example.test. TXT".to_owned(), BTreeSet::from([234])),
            ])
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_apex_a_disagreement_allows_partial_authority_samples() -> Result<()> {
        let apex = name("example.test")?;
        let child = name(CHILD)?;
        let recursive = [
            Record::from_rdata(apex.clone(), 60, RData::A(A::new(192, 0, 2, 1))),
            Record::from_rdata(child.clone(), 120, RData::A(A::new(192, 0, 2, 10))),
        ];
        let mut replies = recursive.clone();
        replies[0].data = RData::A(A::new(192, 0, 2, 2));
        assert_eq!(
            sample_records(&apex, &replies, &recursive).await?.ttls,
            BTreeMap::from([(question_key(&child, RecordType::A), BTreeSet::from([120]))])
        );
        replies[1].data = RData::A(A::new(192, 0, 2, 11));
        assert_eq!(
            sample_records(&apex, &replies, &recursive).await.err(),
            Some("authoritative_sources_disagree")
        );
        Ok(())
    }
}
