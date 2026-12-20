use std::collections::BTreeSet;

use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, RecordType, rdata::caa::read_issuer};

use crate::config::dns_name;
use crate::edge::sha256;
use crate::report::{
    CaaDisposition, CaaProperty, Evidence, Finding, LookupEvidence, LookupSource, RecordValue,
    RecordValues,
};

const MAX_VALUES_SHOWN: usize = 3;
const MAX_INTERMEDIATE_ALIASES_SHOWN: usize = 4;

pub(super) fn safe_name(raw: &str) -> Option<String> {
    if raw == "." {
        return Some(raw.to_owned());
    }
    dns_name(raw, true).ok()
}

pub(super) fn question_fields(key: &str) -> Option<(String, String)> {
    let (owner, kind) = key.split_once(' ')?;
    let record_type = kind.parse::<RecordType>().ok()?;
    Some((safe_name(owner)?, record_type.to_string()))
}

pub(super) fn caa_property(tag: &str, flags: Option<u8>, value: &[u8]) -> CaaProperty {
    let tag = match tag {
        tag if tag.eq_ignore_ascii_case("issue") => "issue",
        tag if tag.eq_ignore_ascii_case("issuewild") => "issuewild",
        tag if tag.eq_ignore_ascii_case("iodef") => "iodef",
        _ => "other",
    };
    let (issuer, disposition) = if matches!(tag, "issue" | "issuewild") {
        match read_issuer(value) {
            Ok((Some(issuer), _)) => match dns_name(&issuer.to_ascii(), false) {
                Ok(issuer) => (Some(issuer), None),
                Err(_) => (None, Some(CaaDisposition::Malformed)),
            },
            Ok((None, _)) => (None, Some(CaaDisposition::Deny)),
            Err(_) => (None, Some(CaaDisposition::Malformed)),
        }
    } else {
        (None, Some(CaaDisposition::Redacted))
    };
    CaaProperty {
        tag: tag.to_owned(),
        flags,
        issuer,
        disposition,
    }
}

fn safe_value(kind: &str, value: &str) -> Option<RecordValue> {
    match kind {
        "A" | "AAAA" => value.parse().ok().map(RecordValue::Address),
        "NS" | "CNAME" => safe_name(value).map(RecordValue::Host),
        "MX" => {
            let (preference, host) = value.split_once(' ')?;
            Some(RecordValue::MailExchange {
                preference: preference.parse().ok()?,
                host: safe_name(host)?,
            })
        }
        "CAA" => {
            let (flags, rest) = value.split_once(' ')?;
            let (tag, data) = rest.split_once(' ')?;
            // A property occupies at most one wire message. Never decode an oversized stored value.
            if data.len() > usize::from(u16::MAX) * 2 {
                return None;
            }
            Some(RecordValue::Caa(caa_property(
                tag,
                Some(flags.parse().ok()?),
                &hex::decode(data).ok()?,
            )))
        }
        "DNSKEY" => Some(RecordValue::Sha256(sha256(value.as_bytes()))),
        _ => None,
    }
}

pub(super) fn record_values<'a>(
    kind: &str,
    values: impl Iterator<Item = &'a String>,
) -> RecordValues {
    let mut summary = RecordValues {
        count: 0,
        values: Vec::new(),
    };
    for value in values {
        summary.count = summary.count.saturating_add(1);
        if summary.count <= MAX_VALUES_SHOWN as u32
            && let Some(value) = safe_value(kind, value)
        {
            summary.values.push(value);
        }
    }
    summary
}

pub(super) fn record_change(
    key: &str,
    server: Option<String>,
    before: &BTreeSet<String>,
    after: &BTreeSet<String>,
) -> Option<Evidence> {
    let (owner, record_type) = question_fields(key)?;
    Some(Evidence::RecordChange {
        owner,
        server,
        before: record_values(&record_type, before.difference(after)),
        after: record_values(&record_type, after.difference(before)),
        record_type,
    })
}

pub(super) fn response_outcome(code: ResponseCode, empty: bool, alias: bool) -> &'static str {
    if alias {
        return "alias";
    }
    match code {
        ResponseCode::NXDomain => "nxdomain",
        ResponseCode::ServFail => "servfail",
        ResponseCode::NoError if empty => "no_data",
        _ => "answer",
    }
}

pub(super) fn lookup(owner: &Name, kind: RecordType, outcome: &str) -> LookupEvidence {
    let mut evidence = LookupEvidence {
        owner: String::new(),
        record_type: kind.to_string(),
        outcome: outcome.to_owned(),
        selector: None,
        terminal: None,
        authority_zone: None,
        aliases: Vec::new(),
        aliases_omitted: None,
        sources: Vec::new(),
    };
    lookup_path(&mut evidence, owner, &[], owner);
    evidence
}

pub(super) fn lookup_path(
    evidence: &mut LookupEvidence,
    question: &Name,
    seen: &[Name],
    terminal: &Name,
) {
    evidence.owner = safe_name(&question.to_ascii()).unwrap_or_else(|| "[redacted]".to_owned());
    evidence.selector = (evidence.record_type == "TXT")
        .then(|| {
            evidence
                .owner
                .split_once("._domainkey.")
                .map(|(selector, _)| selector.to_owned())
        })
        .flatten();
    if !seen.is_empty() {
        evidence.terminal =
            safe_name(&terminal.to_ascii()).or_else(|| Some("[redacted]".to_owned()));
    }
    let intermediate = seen.get(1..).unwrap_or_default();
    let omit = intermediate
        .len()
        .saturating_sub(MAX_INTERMEDIATE_ALIASES_SHOWN);
    evidence.aliases = intermediate
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            *index < MAX_INTERMEDIATE_ALIASES_SHOWN - 1 || *index + 1 == intermediate.len()
        })
        .map(|(_, hop)| hop)
        .map(|hop| safe_name(&hop.to_ascii()).unwrap_or_else(|| "[redacted]".to_owned()))
        .collect();
    if omit != 0 {
        evidence.aliases_omitted = u32::try_from(omit).ok();
    }
}

pub(super) fn source(server: String, outcome: &str) -> LookupSource {
    LookupSource {
        server,
        outcome: outcome.to_owned(),
        address: None,
        authenticated: None,
        alias: None,
        records: None,
        ttls: Vec::new(),
    }
}

#[derive(Clone)]
pub(crate) struct LookupFailure {
    pub code: &'static str,
    pub evidence: Box<LookupEvidence>,
}

impl LookupFailure {
    pub fn new(owner: &Name, kind: RecordType, code: &'static str) -> Self {
        Self {
            code,
            evidence: Box::new(lookup(owner, kind, code)),
        }
    }

    pub fn finding(self) -> Finding {
        Finding::new(self.code, 1, false).with_detail(Evidence::Lookup(*self.evidence))
    }

    pub fn recode(mut self, code: &'static str) -> Self {
        self.code = code;
        self
    }
}

impl From<LookupFailure> for &'static str {
    fn from(failure: LookupFailure) -> Self {
        failure.code
    }
}
