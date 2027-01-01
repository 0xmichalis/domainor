use serde::{Deserialize, Serialize};

const MAX_DETAILS_BYTES: usize = 4 * 1024;
const MAX_DETAILS: usize = 16;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub count: u32,
    pub drift: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    details: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    details_omitted: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    RecordChange {
        owner: String,
        record_type: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        before: RecordValues,
        after: RecordValues,
    },
    Authority {
        server: String,
        change: AuthorityChange,
    },
    TtlChange {
        server: String,
        owner: String,
        record_type: String,
        before: Vec<u32>,
        after: Vec<u32>,
    },
    Lookup(LookupEvidence),
    Caa {
        owner: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy_owner: Option<String>,
        property: CaaProperty,
    },
    Hsts {
        owner: String,
        max_age_seconds: u64,
    },
    Mail {
        owner: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityChange {
    Added,
    Removed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RecordValues {
    pub count: u32,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub values: Vec<RecordValue>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordValue {
    Address(std::net::IpAddr),
    Host(String),
    MailExchange { preference: u16, host: String },
    Caa(CaaProperty),
    Sha256(String),
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CaaProperty {
    pub tag: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<CaaDisposition>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CaaDisposition {
    Deny,
    Malformed,
    Redacted,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LookupEvidence {
    pub owner: String,
    pub record_type: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_zone: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aliases_omitted: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub sources: Vec<LookupSource>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct LookupSource {
    pub server: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<std::net::IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<RecordValues>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ttls: Vec<u32>,
}

impl Finding {
    pub fn new(code: &str, count: usize, drift: bool) -> Self {
        Self {
            code: code.to_owned(),
            count: u32::try_from(count).unwrap_or(u32::MAX),
            drift,
            certificate: None,
            record_name: None,
            details: Vec::new(),
            details_omitted: None,
        }
    }

    pub fn add_detail(&mut self, detail: Evidence) {
        if self.details.len() < MAX_DETAILS {
            self.details.push(detail);
            if serde_json::to_vec(&self.details).is_ok_and(|bytes| bytes.len() <= MAX_DETAILS_BYTES)
            {
                return;
            }
            self.details.pop();
        }
        self.details_omitted = Some(self.details_omitted.unwrap_or_default().saturating_add(1));
    }

    pub fn added_count(&mut self) {
        self.count = self.count.saturating_add(1);
    }

    pub fn with_detail(mut self, detail: Evidence) -> Self {
        self.add_detail(detail);
        self
    }
}

#[derive(Serialize)]
pub struct Target {
    pub kind: &'static str,
    pub host: Option<String>,
    pub findings: Vec<Finding>,
    pub coverage_errors: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dmarc_stage: Option<DmarcStage>,
}

#[derive(Serialize)]
pub struct DmarcStage {
    pub target: &'static str,
    pub expires_on: String,
    pub status: DmarcStageStatus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DmarcStageStatus {
    Active,
    TargetMet,
    Expired,
    Unmet,
    Unverified,
}

impl Target {
    pub fn new(kind: &'static str, host: Option<String>) -> Self {
        Self {
            kind,
            host,
            findings: Vec::new(),
            coverage_errors: Vec::new(),
            dmarc_stage: None,
        }
    }

    pub fn error(&mut self, code: &'static str) {
        if !self.coverage_errors.contains(&code) {
            self.coverage_errors.push(code);
        }
    }

    pub fn count(&mut self, code: &'static str, count: usize) {
        if count != 0 {
            self.findings.push(Finding::new(code, count, true));
        }
    }
}

pub fn exit_status(targets: &[Target]) -> u8 {
    if targets
        .iter()
        .any(|target| target.findings.iter().any(|finding| finding.drift))
    {
        1
    } else if targets
        .iter()
        .any(|target| !target.coverage_errors.is_empty())
    {
        2
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Result;
    use crate::state::Event;

    #[test]
    fn finding_omits_details_beyond_its_item_and_encoded_byte_limits() -> Result<()> {
        let make_detail = |len| Evidence::Mail {
            owner: "a".repeat(len),
            reason: None,
        };
        let empty = serde_json::to_vec(&[make_detail(0)]).map_err(|_| "fixture_encode")?;
        let exact = MAX_DETAILS_BYTES - empty.len();
        let mut finding = Finding::new("mail_records_changed", 1, true);
        finding.add_detail(make_detail(exact + 1));
        assert!(finding.details.is_empty());
        assert_eq!(finding.details_omitted, Some(1));
        finding.add_detail(make_detail(exact));
        assert_eq!(
            serde_json::to_vec(&finding.details)
                .map_err(|_| "fixture_encode")?
                .len(),
            MAX_DETAILS_BYTES
        );
        finding.add_detail(make_detail(0));
        assert_eq!(finding.details_omitted, Some(2));

        let event = Event {
            target: None,
            check: "security".to_owned(),
            host: Some(format!(
                "{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(61)
            )),
            at: i64::MAX,
            finding: finding.clone(),
            coverage_error: false,
            drift_revision: Some(i64::MAX),
        };
        let encoded = serde_json::to_vec(&event).map_err(|_| "fixture_encode")?;
        assert!(encoded.len() <= 8192);
        let decoded: Event = serde_json::from_slice(&encoded).map_err(|_| "fixture_decode")?;
        assert_eq!(decoded.finding, finding);

        let mut finding = Finding::new("dns_record_sets_changed", MAX_DETAILS + 1, true);
        for _ in 0..=MAX_DETAILS {
            finding.add_detail(make_detail(0));
        }
        assert_eq!(finding.details.len(), MAX_DETAILS);
        assert_eq!(finding.details_omitted, Some(1));
        assert_eq!(finding.count, (MAX_DETAILS + 1) as u32);
        Ok(())
    }

    #[test]
    fn legacy_event_round_trips_without_optional_details() -> Result<()> {
        let legacy = serde_json::json!({
            "check": "dns", "host": "example.test", "at": 7, "coverage_error": false,
            "drift_revision": 2, "finding": {"code": "dns_record_sets_changed", "count": 1, "drift": true},
        });
        let event: Event = serde_json::from_value(legacy.clone()).map_err(|_| "fixture_decode")?;
        assert_eq!(
            serde_json::to_value(&event).map_err(|_| "fixture_encode")?,
            legacy
        );
        Ok(())
    }
}

#[cfg(test)]
mod combined_storage_evidence_test {
    use super::*;
    use crate::config::Check;
    use crate::input::Result;
    use crate::state::{Store, Update};

    #[test]
    fn capped_evidence_journals_and_appears_in_pending_revision() -> Result<()> {
        let detail = |len| Evidence::Mail {
            owner: "a".repeat(len),
            reason: None,
        };
        let size = serde_json::to_vec(&[detail(0)])
            .map_err(|_| "fixture_encode")?
            .len();
        let mut changed = Finding::new("mail_records_changed", 1, true);
        changed.add_detail(detail(MAX_DETAILS_BYTES - size));
        changed.add_detail(detail(1));
        let finding_json = serde_json::to_value(&changed).map_err(|_| "fixture_json")?;
        let coverage =
            Finding::new("dns_insufficient_sources", 1, false).with_detail(Evidence::Mail {
                owner: "_dmarc.example.test".to_owned(),
                reason: None,
            });
        let host = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let tmp = tempfile::tempdir().map_err(|_| "fixture_tmp")?;
        let path = tmp.path().join("state.sqlite");
        let store = Store::open(&path)?;
        store
            .record_poll::<()>(Update {
                target: None,
                check: Check::Security,
                host: Some(&host),
                at: i64::MAX,
                previous: None,
                snapshot: None,
                findings: &[changed.clone(), coverage.clone()],
                errors: &["dns_insufficient_sources"],
            })
            .recorded?;
        drop(store);

        let store = Store::open(&path)?;
        let events = store.events()?;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].finding, coverage);
        assert!(events[0].coverage_error);
        assert_eq!(events[1].finding, changed);
        assert_eq!(events[1].drift_revision, Some(1));
        let pending =
            serde_json::to_value(Store::pending(&path)?).map_err(|_| "fixture_pending")?;
        let security = pending
            .as_array()
            .and_then(|checks| checks.iter().find(|check| check["check"] == "security"))
            .ok_or("fixture_security_pending")?;
        assert_eq!(security["revisions"][0]["findings"][0], finding_json);
        assert_eq!(security["revisions"][0]["omitted_findings"], 0);
        Ok(())
    }
}
