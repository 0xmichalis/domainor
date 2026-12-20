use serde::{Deserialize, Serialize};

use crate::config::{Check, Config, Domain};
use crate::input::Result;

/// The labels are private data-lineage identifiers, never report output.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcePair {
    observation: String,
    corroboration: String,
    #[serde(default)]
    operator_verified: bool,
}

impl SourcePair {
    pub fn validate(&self) -> Result<()> {
        if [&self.observation, &self.corroboration]
            .into_iter()
            .all(|id| {
                (1..=64).contains(&id.len())
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
        {
            Ok(())
        } else {
            Err("invalid_evidence_source_id")
        }
    }

    fn independence(&self) -> Independence {
        if self.observation.eq_ignore_ascii_case(&self.corroboration) {
            Independence::SourceReused
        } else if self.operator_verified {
            Independence::OperatorVerified
        } else {
            Independence::Unknown
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainSources {
    pub dns: Option<SourcePair>,
    pub ct: Option<SourcePair>,
}

impl DomainSources {
    pub fn validate(&self) -> Result<()> {
        for pair in [&self.dns, &self.ct].into_iter().flatten() {
            pair.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Independence {
    SourceReused,
    Unknown,
    OperatorVerified,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    PublicSecurityLookups,
    ConfigurationOnly,
}

#[derive(Serialize)]
struct ReviewSource {
    independence: Independence,
    scope: Scope,
}

impl ReviewSource {
    fn new(pair: Option<&SourcePair>, scope: Scope) -> Self {
        Self {
            independence: pair.map_or(Independence::Unknown, SourcePair::independence),
            scope,
        }
    }

    fn write(&self, out: &mut impl std::io::Write, label: &str) -> std::io::Result<()> {
        let detail = match self.independence {
            Independence::SourceReused => {
                "source reuse declared; matching results are not independent"
            }
            Independence::Unknown => "independence unverified; verify operators and upstream data",
            Independence::OperatorVerified => {
                "independence attested by operator, not verified by this run"
            }
        };
        let scope = match self.scope {
            Scope::PublicSecurityLookups => {
                "public security lookups only; see coverage and findings"
            }
            Scope::ConfigurationOnly => "configured only; not checked by review",
        };
        writeln!(out, "Evidence sources ({label}): {detail} ({scope}).")
    }
}

#[derive(Serialize)]
pub struct ReviewSources {
    dns: ReviewSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    ct: Option<ReviewSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    edge: Option<ReviewSource>,
}

impl ReviewSources {
    pub fn new(domain: &Domain, config: Option<&Config>) -> Self {
        Self {
            dns: ReviewSource::new(
                domain.evidence_sources.dns.as_ref(),
                Scope::PublicSecurityLookups,
            ),
            ct: config
                .filter(|config| domain.ct && config.interval(Check::Ct).is_some())
                .map(|_| {
                    ReviewSource::new(
                        domain.evidence_sources.ct.as_ref(),
                        Scope::ConfigurationOnly,
                    )
                }),
            edge: config
                .filter(|config| config.edge_manifest.is_some())
                .map(|config| {
                    ReviewSource::new(
                        config.edge_evidence_sources.as_ref(),
                        Scope::ConfigurationOnly,
                    )
                }),
        }
    }

    pub fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        self.dns.write(out, "DNS")?;
        if let Some(ct) = &self.ct {
            ct.write(out, "CT")?;
        }
        if let Some(edge) = &self.edge {
            edge.write(out, "edge")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{report::Target, review};

    #[test]
    fn reviews_distinguish_reuse_unknown_and_operator_verified_without_leaking_inputs()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
database = "local.sqlite"
ct_interval_seconds = 3600
edge_interval_seconds = 900
edge_manifest = "internal-approved-edge-path.json"
[edge_evidence_sources]
observation = "private-live-origin-label"
corroboration = "private-approval-label"
operator_verified = true

[[domains]]
name = "example.test"
ct = true
ct_reference = { url = "https://private-inventory.example.net/reference?key=private-query" }
[domains.evidence_sources.dns]
observation = "shared-upstream"
corroboration = "SHARED-UPSTREAM"
operator_verified = true
[domains.evidence_sources.ct]
observation = "private-ct-primary"
corroboration = "private-ct-reference"
"#,
        )?;
        let config = Config::read(&path)?;
        let targets = [Target::new("security", Some("example.test".into()))];
        let reports = review::json_reports(&config.domains, Some(&config), &targets)?;
        let json = serde_json::to_value(reports)?;
        let value = &json[0]["evidence_sources"];
        assert_eq!(json[0]["host"], "example.test");
        assert_eq!(json[0]["coverage_errors"], serde_json::json!([]));
        assert_eq!(value["dns"]["independence"], "source_reused");
        assert_eq!(value["ct"]["independence"], "unknown");
        assert_eq!(value["edge"]["independence"], "operator_verified");
        assert_eq!(value["dns"]["scope"], "public_security_lookups");
        assert_eq!(value["ct"]["scope"], "configuration_only");
        assert_eq!(value["edge"]["scope"], "configuration_only");

        let mut output = Vec::new();
        review::write(&mut output, &config.domains, Some(&config), &targets)?;
        let output = String::from_utf8(output)?;
        assert!(output.contains("source reuse declared"));
        assert!(output.contains("independence unverified"));
        assert!(output.contains("independence attested by operator"));
        assert!(output.contains("configured only; not checked by review"));
        let json = json.to_string();
        for secret in [
            "shared-upstream",
            "SHARED-UPSTREAM",
            "private-ct-primary",
            "private-ct-reference",
            "private-live-origin-label",
            "private-approval-label",
            "private-inventory.example.net",
            "private-query",
            "internal-approved-edge-path.json",
        ] {
            assert!(!output.contains(secret));
            assert!(!json.contains(secret));
        }
        Ok(())
    }

    #[test]
    fn absent_metadata_preserves_existing_configs_and_does_not_imply_independence()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let domain = Domain::for_review("example.test".into())?;
        let report = serde_json::to_value(ReviewSources::new(&domain, None))?;
        assert_eq!(report["dns"]["independence"], "unknown");
        assert!(report.get("ct").is_none());
        assert!(report.get("edge").is_none());
        Ok(())
    }

    #[test]
    fn malformed_source_labels_report_only_a_static_error()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.toml");
        std::fs::write(
            &path,
            r#"
database = "local.sqlite"
[[domains]]
name = "example.test"
[domains.evidence_sources.dns]
observation = "https://private-label.example.net"
corroboration = "reviewed"
"#,
        )?;
        assert_eq!(
            Config::read(&path).err(),
            Some("invalid_evidence_source_id")
        );
        Ok(())
    }
}
