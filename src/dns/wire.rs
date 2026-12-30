use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::{Edns, Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use reqwest::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::evidence::{
    LookupFailure, lookup, lookup_path, record_values, response_outcome, safe_name, source,
};
use crate::http;
use crate::input::Result;
use crate::net::{DOH_PROVIDERS, QUAD9_PROTECTIVE};
use crate::report::{LookupEvidence, LookupSource};

const MAX_DNS_BYTES: usize = u16::MAX as usize;
const MAX_ALIASES: usize = 12;
pub(super) const MAX_ANSWERS: usize = 128;
// Hickory stores at most one OPT and one TSIG outside the additional records.
const MAX_PSEUDO_RECORDS: usize = 2;
const DNS_MEDIA_TYPE: &str = "application/dns-message";

#[derive(Clone, Copy)]
pub struct Resolver<'a> {
    client: &'a Client,
    deadline: Instant,
}

impl<'a> Resolver<'a> {
    pub fn new(client: &'a Client, deadline: Instant) -> Self {
        Self { client, deadline }
    }

    pub async fn query(
        self,
        name: &Name,
        kind: RecordType,
        checking_disabled: bool,
    ) -> std::result::Result<Message, LookupFailure> {
        let failure = |code| LookupFailure::new(name, kind, code);
        let mut request = message(name, kind, true);
        request.metadata.checking_disabled = checking_disabled;
        // RFC 8484 recommends a fixed ID for HTTP queries.
        request.metadata.id = 0;
        let packet = request.to_vec().map_err(|_| failure("dns_query_encode"))?;
        let mut replies: FuturesUnordered<_> = DOH_PROVIDERS
            .iter()
            .map(|provider| {
                let request = &request;
                let packet = &packet;
                async move {
                    (
                        provider.host,
                        self.ask(provider.host, request, packet, name, kind).await,
                    )
                }
            })
            .collect();
        let mut votes = Vec::with_capacity(DOH_PROVIDERS.len());
        let mut errors = Vec::new();
        while let Some((host, reply)) = replies.next().await {
            let (message, answer) = match reply {
                Ok(answer) => answer,
                Err(code) => {
                    errors.push((host, code));
                    continue;
                }
            };
            let authenticated = message.metadata.authentic_data;
            if votes
                .iter()
                .any(|(_, ad, data)| *ad == authenticated && data == &answer)
            {
                if answer.is_some() {
                    return Ok(message);
                }
                votes.push((host, authenticated, answer));
                let mut failure = failure("dns_servfail");
                failure.evidence.sources = recursive_sources(kind, votes, errors);
                return Err(failure);
            }
            votes.push((host, authenticated, answer));
        }
        let mut failure = failure(if votes.len() < 2 {
            "dns_insufficient_sources"
        } else {
            "dns_sources_disagree"
        });
        failure.evidence.sources = recursive_sources(kind, votes, errors);
        Err(failure)
    }

    async fn ask(
        self,
        host: &str,
        request: &Message,
        packet: &[u8],
        name: &Name,
        kind: RecordType,
    ) -> Result<(Message, Option<AnswerData>)> {
        let bytes = self.ask_packet(host, packet).await?;
        let answer = decode(request, &bytes, false)?;
        let data = match answer.metadata.response_code {
            ResponseCode::ServFail => None,
            _ => Some(AnswerData::read(&answer, name, kind)?),
        };
        Ok((answer, data))
    }

    async fn ask_packet(self, host: &str, packet: &[u8]) -> Result<Vec<u8>> {
        let attempt = (Instant::now() + Duration::from_secs(3)).min(self.deadline);
        let http = self
            .client
            .post(format!("https://{host}/dns-query"))
            .header(CONTENT_TYPE, DNS_MEDIA_TYPE)
            .header(ACCEPT, DNS_MEDIA_TYPE)
            .body(packet.to_vec());
        let response = http::read(http, MAX_DNS_BYTES, attempt, false).await?;
        if !response
            .content_type()?
            .0
            .eq_ignore_ascii_case(DNS_MEDIA_TYPE)
        {
            return Err("recursive_content_type");
        }
        Ok(response.bytes)
    }

    pub(super) async fn quad9_reputation(self, owner: &Name) -> Result<Option<&'static str>> {
        let mut request = message(owner, RecordType::A, true);
        request.metadata.id = 0;
        let packet = request.to_vec().map_err(|_| "dns_query_encode")?;
        let bytes = self.ask_packet(QUAD9_PROTECTIVE.host, &packet).await?;
        let answer = decode_frame(&request, &bytes)?;
        reputation(&answer, owner)
    }

    pub async fn resolved(self, question: &Name, kind: RecordType) -> Result<Vec<RData>> {
        Ok(self.resolved_lookup(question, kind).await?.records)
    }

    pub(super) async fn resolved_lookup(
        self,
        question: &Name,
        kind: RecordType,
    ) -> std::result::Result<Resolved, LookupFailure> {
        let mut seen = Vec::new();
        let mut name = question.clone();
        for _ in 0..=MAX_ALIASES {
            if seen.contains(&name) {
                return Err(path_failure(question, kind, &seen, &name, "dns_alias_loop"));
            }
            // Only the requested owner's answer has been corroborated.
            let answer = self
                .query(&name, kind, false)
                .await
                .map_err(|mut failure| {
                    lookup_path(&mut failure.evidence, question, &seen, &name);
                    failure
                })?;
            let failure = |code| path_failure(question, kind, &seen, &name, code);
            let Some(target) = alias_target(&answer, &name).map_err(failure)? else {
                let records: Vec<_> = owner_set(&answer, &name, kind)
                    .map_err(failure)?
                    .into_iter()
                    .map(|rr| rr.data.clone())
                    .collect();
                let outcome =
                    response_outcome(answer.metadata.response_code, records.is_empty(), false);
                let authority_zone = records
                    .is_empty()
                    .then(|| negative_zone(&answer, &name))
                    .flatten();
                return Ok(Resolved {
                    records,
                    seen,
                    terminal: name,
                    outcome,
                    authority_zone,
                });
            };
            seen.push(name);
            name = target;
        }
        Err(path_failure(
            question,
            kind,
            &seen,
            &name,
            "dns_alias_limit",
        ))
    }
}

fn recursive_sources(
    kind: RecordType,
    votes: Vec<(&str, bool, Option<AnswerData>)>,
    errors: Vec<(&str, &str)>,
) -> Vec<LookupSource> {
    let mut sources: Vec<_> = errors
        .into_iter()
        .map(|(host, code)| source(host.to_owned(), code))
        .collect();
    for (host, authenticated, answer) in votes {
        let mut sample = source(host.to_owned(), "servfail");
        sample.authenticated = Some(authenticated);
        if let Some(answer) = answer {
            sample.outcome = response_outcome(
                answer.code,
                answer.values.is_empty(),
                answer.alias.is_some(),
            )
            .to_owned();
            sample.alias = answer.alias.and_then(|alias| safe_name(&alias.to_ascii()));
            if sample.alias.is_none() {
                let mut records = record_values(&kind.to_string(), answer.values.iter());
                records.values.truncate(1);
                sample.records = Some(records);
            }
        }
        sources.push(sample);
    }
    sources.sort_unstable_by(|a, b| a.server.cmp(&b.server));
    sources
}

fn path_failure(
    question: &Name,
    kind: RecordType,
    seen: &[Name],
    terminal: &Name,
    code: &'static str,
) -> LookupFailure {
    let mut failure = LookupFailure::new(question, kind, code);
    lookup_path(&mut failure.evidence, question, seen, terminal);
    failure
}

pub(super) struct Resolved {
    pub records: Vec<RData>,
    seen: Vec<Name>,
    pub terminal: Name,
    pub outcome: &'static str,
    authority_zone: Option<String>,
}

impl Resolved {
    pub fn evidence(&self, question: &Name, kind: RecordType, outcome: &str) -> LookupEvidence {
        let mut evidence = lookup(question, kind, outcome);
        lookup_path(&mut evidence, question, &self.seen, &self.terminal);
        evidence.authority_zone.clone_from(&self.authority_zone);
        evidence
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct AnswerData {
    pub(super) code: ResponseCode,
    pub(super) alias: Option<Name>,
    pub(super) values: BTreeSet<String>,
}

impl AnswerData {
    pub(super) fn read(message: &Message, name: &Name, kind: RecordType) -> Result<Self> {
        let alias = alias_target(message, name)?;
        let values = super::record_set(&owner_set(message, name, kind)?);
        if kind != RecordType::CNAME && alias.is_some() && !values.is_empty() {
            return Err("dns_inconsistent_answer");
        }
        // A direct CNAME answer can establish that the owner has no address or TXT data.
        if kind == RecordType::CNAME
            && (alias.is_some() || message.metadata.response_code == ResponseCode::NXDomain)
            && message.answers.iter().any(|record| {
                &record.name == name
                    && record.dns_class == DNSClass::IN
                    && matches!(
                        record.record_type(),
                        RecordType::A | RecordType::AAAA | RecordType::TXT
                    )
            })
        {
            return Err("dns_inconsistent_answer");
        }
        Ok(Self {
            code: message.metadata.response_code,
            alias,
            values,
        })
    }
}

fn alias_target(answer: &Message, name: &Name) -> Result<Option<Name>> {
    let mut aliases = answers(answer, name, RecordType::CNAME);
    let Some(first) = aliases.next() else {
        return Ok(None);
    };
    if aliases.next().is_some() {
        return Err("dns_multiple_cnames");
    }
    let RData::CNAME(target) = &first.data else {
        return Err("dns_invalid_cname");
    };
    Ok(Some(target.0.clone()))
}

fn message(name: &Name, kind: RecordType, recursive: bool) -> Message {
    let mut request = Message::query();
    request.metadata.recursion_desired = recursive;
    request.metadata.authentic_data = recursive;
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    request.set_edns(edns);
    request.add_query(Query::query(name.clone(), kind));
    request
}

fn check_header(bytes: &[u8]) -> Result<()> {
    let header = Header::read(&mut BinDecoder::new(bytes)).map_err(|_| "dns_malformed_answer")?;
    let counts = header.counts;
    let additional = usize::from(counts.additionals);
    let records = usize::from(counts.answers) + usize::from(counts.authorities) + additional;
    let pseudo_records = additional.min(MAX_PSEUDO_RECORDS);
    if counts.queries != 1 || records > MAX_ANSWERS + pseudo_records {
        return Err("dns_invalid_answer");
    }
    Ok(())
}

fn decode_frame(request: &Message, bytes: &[u8]) -> Result<Message> {
    check_header(bytes)?;
    let answer = Message::from_vec(bytes).map_err(|_| "dns_malformed_answer")?;
    let metadata = &answer.metadata;
    if request.metadata.id != metadata.id
        || metadata.message_type != MessageType::Response
        || metadata.op_code != OpCode::Query
        || metadata.truncation
        || request.queries != answer.queries
        || answer.answers.len() + answer.authorities.len() + answer.additionals.len() > MAX_ANSWERS
    {
        return Err("dns_invalid_answer");
    }
    Ok(answer)
}

fn decode(request: &Message, bytes: &[u8], authoritative: bool) -> Result<Message> {
    let answer = decode_frame(request, bytes)?;
    if (authoritative && !answer.metadata.authoritative)
        || (!authoritative && !answer.metadata.recursion_available)
    {
        return Err("dns_invalid_answer");
    }
    match answer.metadata.response_code {
        ResponseCode::ServFail if !authoritative => Ok(answer),
        ResponseCode::ServFail => Err("dns_servfail"),
        ResponseCode::NoError | ResponseCode::NXDomain => Ok(answer),
        _ => Err("dns_response_code"),
    }
}

// Quad9 documents RFC 8914 EDE policy codes and its legacy NXDOMAIN/RA=0
// response. Never infer a block from NXDOMAIN alone, SERVFAIL, or an outage.
// Return only fixed evidence tokens; EDE extra text is untrusted and private.
fn reputation(answer: &Message, owner: &Name) -> Result<Option<&'static str>> {
    const EDE_OPTION: u16 = 15;
    let mut policy: Option<&'static str> = None;
    let mut other_error = false;
    if let Some(edns) = &answer.edns {
        for (code, option) in &edns.options().options {
            if *code != EdnsCode::Unknown(EDE_OPTION) {
                continue;
            }
            let EdnsOption::Unknown(_, bytes) = option else {
                return Err("quad9_invalid_ede");
            };
            let Some(prefix) = bytes.get(..2) else {
                return Err("quad9_invalid_ede");
            };
            let reason = match u16::from_be_bytes([prefix[0], prefix[1]]) {
                15 => Some("ede_blocked"),
                16 => Some("ede_censored"),
                17 => Some("ede_filtered"),
                _ => None,
            };
            if let Some(reason) = reason {
                // A fixed priority makes option ordering irrelevant.
                policy = Some(policy.map_or(reason, |old| old.min(reason)));
            } else {
                other_error = true;
            }
        }
    }
    if answer.metadata.authoritative {
        return Err("quad9_invalid_response");
    }
    if let Some(reason) = policy {
        return match answer.metadata.response_code {
            ResponseCode::NXDomain | ResponseCode::ServFail => Ok(Some(reason)),
            _ => Err("quad9_invalid_response"),
        };
    }
    if other_error {
        return Err("quad9_extended_error");
    }
    match answer.metadata.response_code {
        ResponseCode::NXDomain
            if !answer.metadata.recursion_available
                && answer.authorities.is_empty()
                && answer.answers.is_empty() =>
        {
            Ok(Some("legacy_blocked"))
        }
        ResponseCode::NoError | ResponseCode::NXDomain if answer.metadata.recursion_available => {
            // Negative proof covers the last CNAME target (RFC 2308 §2.1).
            // Stay inside this reply so only configured names go to Quad9.
            let mut seen = Vec::new();
            let mut current = owner.clone();
            for _ in 0..=MAX_ALIASES {
                let Some(next) = AnswerData::read(answer, &current, RecordType::A)?.alias else {
                    return Ok(None);
                };
                seen.push(current);
                if seen.contains(&next) {
                    return Err("dns_alias_loop");
                }
                current = next;
            }
            Err("dns_alias_limit")
        }
        _ => Err("quad9_unverified_response"),
    }
}

pub async fn connect(address: SocketAddr, deadline: Instant) -> Result<TcpStream> {
    tokio::time::timeout_at(deadline, TcpStream::connect(address))
        .await
        .map_err(|_| "authoritative_tcp_timeout")?
        .map_err(|_| "authoritative_tcp_unreachable")
}

pub async fn authoritative(
    stream: &mut TcpStream,
    name: &Name,
    kind: RecordType,
    deadline: Instant,
) -> Result<Message> {
    let query = message(name, kind, false);
    let packet = query.to_vec().map_err(|_| "dns_query_encode")?;
    let length = u16::try_from(packet.len()).map_err(|_| "dns_query_limit")?;
    let answer = tokio::time::timeout_at(deadline, async {
        stream.write_u16(length).await?;
        stream.write_all(&packet).await?;
        let bytes = stream.read_u16().await?;
        let mut response = vec![0; usize::from(bytes)];
        stream.read_exact(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    })
    .await
    .map_err(|_| "authoritative_tcp_timeout")?
    .map_err(|_| "authoritative_tcp_incomplete")?;
    decode(&query, &answer, true)
}

pub fn answers<'a>(
    message: &'a Message,
    name: &'a Name,
    kind: RecordType,
) -> impl Iterator<Item = &'a Record> {
    message.answers.iter().filter(move |record| {
        &record.name == name && record.record_type() == kind && record.dns_class == DNSClass::IN
    })
}

pub(super) fn has_soa(message: &Message, covers: impl Fn(&Name) -> bool) -> bool {
    message.authorities.iter().any(|record| {
        record.record_type() == RecordType::SOA
            && record.dns_class == DNSClass::IN
            && covers(&record.name)
    })
}

fn negative_zone(message: &Message, owner: &Name) -> Option<String> {
    message
        .authorities
        .iter()
        .filter(|record| {
            record.record_type() == RecordType::SOA
                && record.dns_class == DNSClass::IN
                && record.name.zone_of(owner)
        })
        .max_by_key(|record| record.name.num_labels())
        .and_then(|record| safe_name(&record.name.to_ascii()))
}

pub fn owner_set<'a>(
    message: &'a Message,
    name: &'a Name,
    kind: RecordType,
) -> Result<Vec<&'a Record>> {
    let records: Vec<_> = answers(message, name, kind).collect();
    if !records.is_empty() {
        if message.metadata.response_code != ResponseCode::NoError {
            return Err("dns_inconsistent_answer");
        }
    } else if !has_soa(message, |zone| zone.zone_of(name))
        && answers(message, name, RecordType::CNAME).next().is_none()
    {
        return Err("dns_missing_negative_proof");
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::rdata::{A, CNAME, SOA};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn protective_dns_markers_are_not_normal_recursive_answers() -> Result<()> {
        let owner = super::super::name("example.test")?;
        let request = message(&owner, RecordType::A, true);
        let make = |code, ra| {
            let mut answer = Message::response(request.metadata.id, OpCode::Query);
            answer.add_query(Query::query(owner.clone(), RecordType::A));
            answer.metadata.response_code = code;
            answer.metadata.recursion_available = ra;
            answer
        };
        let legacy = make(ResponseCode::NXDomain, false);
        assert_eq!(reputation(&legacy, &owner), Ok(Some("legacy_blocked")));
        let packet = legacy.to_vec().map_err(|_| "fixture_encode")?;
        assert_eq!(
            decode(&request, &packet, false).err(),
            Some("dns_invalid_answer")
        );
        assert_eq!(
            reputation(&decode_frame(&request, &packet)?, &owner),
            Ok(Some("legacy_blocked"))
        );
        assert_eq!(
            reputation(&make(ResponseCode::NXDomain, true), &owner),
            Err("dns_missing_negative_proof")
        );
        assert_eq!(
            reputation(&make(ResponseCode::ServFail, true), &owner),
            Err("quad9_unverified_response")
        );
        assert_eq!(
            reputation(&make(ResponseCode::NoError, false), &owner),
            Err("quad9_unverified_response")
        );
        let mut negative = make(ResponseCode::NXDomain, true);
        negative.add_authority(Record::from_rdata(
            owner.clone(),
            60,
            RData::SOA(SOA::new(owner.clone(), owner.clone(), 1, 1, 1, 1, 1)),
        ));
        assert_eq!(reputation(&negative, &owner), Ok(None));
        negative.metadata.recursion_available = false;
        assert_eq!(
            reputation(&negative, &owner),
            Err("quad9_unverified_response")
        );
        let mut positive = make(ResponseCode::NoError, true);
        positive.add_answer(Record::from_rdata(
            owner.clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        assert_eq!(reputation(&positive, &owner), Ok(None));
        for (data, expected) in [
            (vec![0, 15], Ok(Some("ede_blocked"))),
            (vec![0, 16], Ok(Some("ede_censored"))),
            (vec![0, 17], Ok(Some("ede_filtered"))),
            (vec![0, 6], Err("quad9_extended_error")),
            (vec![0], Err("quad9_invalid_ede")),
        ] {
            let mut edns = Edns::new();
            edns.options_mut().insert(EdnsOption::Unknown(15, data));
            for mut answer in [legacy.clone(), make(ResponseCode::ServFail, true)] {
                answer.set_edns(edns.clone());
                let packet = answer.to_vec().map_err(|_| "fixture_encode")?;
                assert_eq!(
                    reputation(&decode_frame(&request, &packet)?, &owner),
                    expected
                );
            }
        }
        let mut wrong = legacy;
        wrong.metadata.id = request.metadata.id.wrapping_add(1);
        assert_eq!(
            decode_frame(&request, &wrong.to_vec().map_err(|_| "fixture_encode")?).err(),
            Some("dns_invalid_answer")
        );
        Ok(())
    }

    #[test]
    fn protective_dns_requires_evidence_for_the_final_alias_target() -> Result<()> {
        let owner = super::super::name("www.example.test")?;
        let zone = super::super::name("provider.example")?;
        let target = super::super::name("site.provider.example")?;
        let mut answer = Message::response(0, OpCode::Query);
        answer.metadata.recursion_available = true;
        answer.add_answer(Record::from_rdata(
            owner.clone(),
            60,
            RData::CNAME(CNAME(target.clone())),
        ));
        assert_eq!(
            reputation(&answer, &owner),
            Err("dns_missing_negative_proof")
        );

        let mut cycle = answer.clone();
        cycle.add_answer(Record::from_rdata(
            target.clone(),
            60,
            RData::CNAME(CNAME(owner.clone())),
        ));
        assert_eq!(reputation(&cycle, &owner), Err("dns_alias_loop"));

        let mut positive = answer.clone();
        positive.add_answer(Record::from_rdata(
            target.clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        assert_eq!(reputation(&positive, &owner), Ok(None));

        answer.metadata.response_code = ResponseCode::NXDomain;
        answer.add_authority(Record::from_rdata(
            zone.clone(),
            60,
            RData::SOA(SOA::new(zone.clone(), zone, 1, 1, 1, 1, 1)),
        ));
        assert_eq!(reputation(&answer, &owner), Ok(None));
        answer.authorities[0].name = owner.clone();
        assert_eq!(
            reputation(&answer, &owner),
            Err("dns_missing_negative_proof")
        );
        Ok(())
    }

    #[test]
    fn protective_dns_bounds_in_packet_aliases() -> Result<()> {
        let mut answer = Message::response(0, OpCode::Query);
        answer.metadata.recursion_available = true;
        let mut target = super::super::name("end.example.test")?;
        answer.add_answer(Record::from_rdata(
            target.clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        for i in 1..=13 {
            let owner = super::super::name(&format!("{i}.example.test"))?;
            answer.add_answer(Record::from_rdata(
                owner.clone(),
                60,
                RData::CNAME(CNAME(target)),
            ));
            let expected = if i <= 12 {
                Ok(None)
            } else {
                Err("dns_alias_limit")
            };
            assert_eq!(reputation(&answer, &owner), expected);
            target = owner;
        }
        Ok(())
    }

    #[test]
    fn header_checks_question_count_and_rejects_oversized_record_counts() -> Result<()> {
        let owner = super::super::name("example.test")?;
        let request = message(&owner, RecordType::A, true);
        let mut header = [0; 12];
        assert_eq!(check_header(&header[..11]), Err("dns_malformed_answer"));
        assert_eq!(check_header(&header), Err("dns_invalid_answer"));
        header[5] = 2;
        assert_eq!(check_header(&header), Err("dns_invalid_answer"));
        header[5] = 1;
        assert_eq!(check_header(&header), Ok(()));
        header[6..8].copy_from_slice(&128_u16.to_be_bytes());
        assert_eq!(check_header(&header), Ok(()));
        header[6..8].copy_from_slice(&129_u16.to_be_bytes());
        assert_eq!(check_header(&header), Err("dns_invalid_answer"));
        header[6..8].copy_from_slice(&4096_u16.to_be_bytes());
        assert_eq!(
            decode(&request, &header, false).err(),
            Some("dns_invalid_answer")
        );
        Ok(())
    }

    #[test]
    fn record_limit_accepts_opt_and_tsig_without_counting_them_as_records() -> Result<()> {
        use hickory_proto::rr::rdata::{TSIG, tsig::TsigAlgorithm};

        let owner = super::super::name("example.test")?;
        let request = message(&owner, RecordType::A, true);
        let mut base = Message::response(request.metadata.id, OpCode::Query);
        base.metadata.recursion_available = true;
        base.add_query(Query::query(owner.clone(), RecordType::A));
        let record = Record::from_rdata(owner.clone(), 60, RData::A(A::new(192, 0, 2, 1)));
        for _ in 0..64 {
            base.add_answer(record.clone());
            base.add_authority(record.clone());
        }
        for (opt, tsig) in [(false, false), (true, false), (true, true)] {
            let mut answer = base.clone();
            if opt {
                answer.set_edns(Edns::new());
            }
            if tsig {
                let signature = TSIG::new(TsigAlgorithm::HmacSha256, 0, 0, vec![], 0, None, vec![]);
                answer.set_signature(Box::new(Record::from_rdata(owner.clone(), 0, signature)));
            }
            let packet = answer.to_vec().map_err(|_| "fixture_answer")?;
            assert_eq!(check_header(&packet), Ok(()));
            let decoded = decode(&request, &packet, false)?;
            assert_eq!(decoded.edns.is_some(), opt);
            assert_eq!(decoded.signature.is_some(), tsig);
            assert_eq!(decoded.answers.len() + decoded.authorities.len(), 128);

            answer.add_additional(record.clone());
            let packet = answer.to_vec().map_err(|_| "fixture_answer")?;
            assert_eq!(
                decode(&request, &packet, false).err(),
                Some("dns_invalid_answer")
            );
            if tsig {
                assert_eq!(check_header(&packet), Err("dns_invalid_answer"));
            } else {
                // The header alone cannot tell whether an additional record is a pseudo-record.
                assert_eq!(check_header(&packet), Ok(()));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn any_matching_pair_corroborates_a_recursive_answer() -> Result<()> {
        use crate::test_http::{Fixture, Request};
        #[derive(Clone, Copy)]
        enum Response {
            Address(u8, bool),
            ServFail,
            Offline,
            Malformed,
        }
        use Response::{Address, Malformed, Offline, ServFail};
        let good = Address(1, true);
        let dissent = Address(9, true);
        let unsigned = Address(1, false);
        let cases = [
            ([good, good, good], Ok(1)),
            ([good, good, dissent], Ok(1)),
            ([good, dissent, good], Ok(1)),
            ([dissent, good, good], Ok(1)),
            ([Offline, good, good], Ok(1)),
            ([good, Malformed, good], Ok(1)),
            ([good, good, ServFail], Ok(1)),
            ([unsigned, good, good], Ok(1)),
            ([good, Offline, Malformed], Err("dns_insufficient_sources")),
            (
                [good, Address(2, true), Address(3, true)],
                Err("dns_sources_disagree"),
            ),
            ([good, unsigned, Offline], Err("dns_sources_disagree")),
            (
                [good, Address(2, true), Malformed],
                Err("dns_sources_disagree"),
            ),
            ([good, ServFail, ServFail], Err("dns_servfail")),
        ];
        let hosts = DOH_PROVIDERS.map(|resolver| resolver.host);
        let fixture = Fixture::start(&hosts, move |req| {
            assert!(req.authorization.is_none());
            let voter = hosts
                .iter()
                .position(|host| *host == req.host)
                .ok_or("fixture_voter")?;
            let request = Message::from_vec(&req.body).map_err(|_| "fixture_question")?;
            let query = request.queries.first().ok_or("fixture_question")?;
            let index = query
                .name()
                .to_ascii()
                .strip_suffix(".test.")
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or("fixture_name")?;
            let response = cases.get(index).ok_or("fixture_case")?.0[voter];
            let mut answer = Message::response(request.metadata.id, OpCode::Query);
            answer.add_query(query.clone());
            answer.metadata.recursion_available = true;
            match response {
                Offline => return Ok(Request::response("503 Unavailable", "", b"")),
                Malformed => {
                    return Ok(Request::response(
                        "200 OK",
                        "Content-Type: application/dns-message\r\n",
                        b"bad",
                    ));
                }
                ServFail => answer.metadata.response_code = ResponseCode::ServFail,
                Address(octet, authenticated) => {
                    answer.metadata.authentic_data = authenticated;
                    answer.add_answer(Record::from_rdata(
                        query.name().clone(),
                        if voter == 0 { 20 } else { 100 },
                        RData::A(A::new(8, 8, 8, octet)),
                    ));
                }
            }
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/dns-message\r\n",
                &answer.to_vec().map_err(|_| "fixture_answer")?,
            ))
        })
        .await?;
        fixture
            .run(async {
                let resolver =
                    Resolver::new(&fixture.client, Instant::now() + Duration::from_secs(5));
                for (index, (_, expected)) in cases.iter().enumerate() {
                    let name = super::super::name(&format!("{index}.test"))?;
                    let reply = resolver.query(&name, RecordType::A, false).await;
                    if let Err(failure) = &reply
                        && failure.code != "dns_servfail"
                    {
                        let sources = &failure.evidence.sources;
                        assert_eq!(sources.len(), 3);
                        assert_eq!(failure.evidence.owner, format!("{index}.test"));
                        for source in sources {
                            let position = hosts
                                .iter()
                                .position(|host| *host == source.server)
                                .ok_or("fixture_source")?;
                            match cases[index].0[position] {
                                Address(octet, authenticated) => {
                                    assert_eq!(source.authenticated, Some(authenticated));
                                    let records =
                                        source.records.as_ref().ok_or("fixture_sources")?;
                                    assert_eq!(
                                        records.values,
                                        [crate::report::RecordValue::Address(
                                            std::net::Ipv4Addr::new(8, 8, 8, octet).into()
                                        )]
                                    );
                                }
                                Offline => assert_eq!(source.outcome, "http_status"),
                                Malformed => assert_eq!(source.outcome, "dns_malformed_answer"),
                                ServFail => assert_eq!(source.outcome, "servfail"),
                            }
                        }
                    }
                    let result = reply.map_err(|failure| failure.code).and_then(|message| {
                        assert!(message.metadata.authentic_data);
                        if let Some(RData::A(address)) = answers(&message, &name, RecordType::A)
                            .next()
                            .map(|rr| &rr.data)
                        {
                            Ok(address.0.octets()[3])
                        } else {
                            Err("fixture_missing_address")
                        }
                    });
                    assert_eq!(&result, expected, "case {index}");
                }
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn resolved_lookup_enforces_the_alias_limit() -> Result<()> {
        use crate::test_http::{Fixture, Request};

        let address = A::new(192, 0, 2, 1);
        let hosts = DOH_PROVIDERS.map(|provider| provider.host);
        let fixture = Fixture::start(&hosts, move |req| {
            let request = Message::from_vec(&req.body).map_err(|_| "fixture_question")?;
            let query = request.queries.first().ok_or("fixture_question")?;
            let hop = query
                .name()
                .to_ascii()
                .strip_suffix(".example.test.")
                .and_then(|label| label.parse::<u8>().ok())
                .ok_or("fixture_name")?;
            let data = match hop {
                0..=12 => RData::CNAME(CNAME(super::super::name(&format!(
                    "{}.example.test",
                    hop + 1
                ))?)),
                13 => RData::A(address),
                _ => return Err("fixture_unexpected_hop"),
            };
            let mut answer = Message::response(request.metadata.id, OpCode::Query);
            answer.add_query(query.clone());
            answer.metadata.recursion_available = true;
            answer.add_answer(Record::from_rdata(query.name().clone(), 60, data));
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/dns-message\r\n",
                &answer.to_vec().map_err(|_| "fixture_answer")?,
            ))
        })
        .await?;
        fixture
            .run(async {
                // The same chain has 12 aliases from owner 1 and 13 aliases from owner 0.
                let accepted = super::super::name("1.example.test")?;
                let rejected = super::super::name("0.example.test")?;
                let resolver =
                    Resolver::new(&fixture.client, Instant::now() + Duration::from_secs(5));
                assert_eq!(
                    resolver.resolved(&accepted, RecordType::A).await,
                    Ok(vec![RData::A(address)])
                );
                assert_eq!(
                    resolver.resolved(&rejected, RecordType::A).await,
                    Err("dns_alias_limit")
                );
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn recursive_txt_votes_require_matching_multiplicity() -> Result<()> {
        use crate::test_http::{Fixture, Request};
        use hickory_proto::rr::rdata::TXT;

        let hosts = DOH_PROVIDERS.map(|provider| provider.host);
        let fixture = Fixture::start(&hosts, move |req| {
            if req.host == hosts[2] {
                return Ok(Request::response("503 Unavailable", "", b""));
            }
            let request = Message::from_vec(&req.body).map_err(|_| "fixture_question")?;
            let query = request.queries.first().ok_or("fixture_question")?;
            let mut answer = Message::response(request.metadata.id, OpCode::Query);
            answer.add_query(query.clone());
            answer.metadata.recursion_available = true;
            let record = |chunks: &[&str]| {
                let txt = TXT::try_new(chunks.iter().map(|chunk| chunk.as_bytes()))
                    .map_err(|_| "fixture_txt")?;
                Ok::<_, &'static str>(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::TXT(txt),
                ))
            };
            answer.add_answer(record(&["onetwo"])?);
            if req.host == hosts[1] {
                answer.add_answer(record(&["one", "two"])?);
            }
            Ok(Request::response(
                "200 OK",
                "Content-Type: application/dns-message\r\n",
                &answer.to_vec().map_err(|_| "fixture_answer")?,
            ))
        })
        .await?;
        fixture
            .run(async {
                let owner = super::super::name("_verify.example.test")?;
                let resolver =
                    Resolver::new(&fixture.client, Instant::now() + Duration::from_secs(5));
                let failure = resolver
                    .query(&owner, RecordType::TXT, false)
                    .await
                    .err()
                    .ok_or("fixture_expected_disagreement")?;
                assert_eq!(failure.code, "dns_sources_disagree");
                for (host, count) in [(hosts[0], 1), (hosts[1], 2)] {
                    let summary = failure
                        .evidence
                        .sources
                        .iter()
                        .find(|source| source.server == host)
                        .and_then(|source| source.records.as_ref())
                        .ok_or("fixture_vote")?;
                    assert_eq!(summary.count, count);
                    assert!(summary.values.is_empty());
                }
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn exhausted_recursive_deadline_reports_each_source_without_sending_a_request()
    -> Result<()> {
        use crate::test_http::Fixture;

        let fixture = Fixture::start(&DOH_PROVIDERS.map(|provider| provider.host), |_| {
            Err("unexpected_request")
        })
        .await?;
        let name = super::super::name("example.test")?;
        let resolver = Resolver::new(&fixture.client, Instant::now());
        let failure = resolver
            .query(&name, RecordType::TXT, false)
            .await
            .err()
            .ok_or("fixture_timeout")?;
        assert_eq!(failure.code, "dns_insufficient_sources");
        assert_eq!(failure.evidence.record_type, "TXT");
        assert_eq!(failure.evidence.sources.len(), DOH_PROVIDERS.len());
        assert!(
            failure
                .evidence
                .sources
                .iter()
                .all(|source| source.outcome == "deadline_exceeded")
        );
        assert!(
            fixture
                .requests
                .lock()
                .map_err(|_| "fixture_lock")?
                .is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn authoritative_tcp_frames_and_checks_question() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0").await.map_err(|_| "bind")?;
        let address = server.local_addr().map_err(|_| "address")?;
        let test_server = tokio::spawn(async move {
            let (mut socket, _) = server.accept().await.map_err(|_| "accept")?;
            for round in 0..2 {
                let length = socket.read_u16().await.map_err(|_| "read frame")?;
                let mut bytes = vec![0; usize::from(length)];
                socket
                    .read_exact(&mut bytes)
                    .await
                    .map_err(|_| "read query")?;
                let query = Message::from_vec(&bytes).map_err(|_| "decode query")?;
                assert!(!query.metadata.recursion_desired);
                let [question] = query.queries.as_slice() else {
                    return Err("wrong question count");
                };
                let mut answer =
                    Message::response(query.metadata.id.wrapping_add(round), OpCode::Query);
                answer.metadata.authoritative = true;
                answer.add_query(question.clone());
                answer.add_answer(Record::from_rdata(
                    question.name().clone(),
                    1234,
                    RData::A(A::new(192, 0, 2, 1)),
                ));
                let bytes = answer.to_vec().map_err(|_| "encode answer")?;
                let length = u16::try_from(bytes.len()).map_err(|_| "frame size")?;
                socket.write_u16(length).await.map_err(|_| "write frame")?;
                socket.write_all(&bytes).await.map_err(|_| "write answer")?;
            }
            Ok::<_, &'static str>(())
        });
        let end = Instant::now() + Duration::from_secs(2);
        let mut socket = connect(address, end).await?;
        let name = Name::from_ascii("example.test.").map_err(|_| "name")?;
        let response = authoritative(&mut socket, &name, RecordType::A, end).await?;
        let records = owner_set(&response, &name, RecordType::A)?;
        assert_eq!(
            records.iter().map(|record| record.ttl).collect::<Vec<_>>(),
            [1234]
        );
        assert_eq!(
            authoritative(&mut socket, &name, RecordType::A, end)
                .await
                .err(),
            Some("dns_invalid_answer")
        );
        test_server.await.map_err(|_| "join")?
    }
}
