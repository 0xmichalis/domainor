use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Deserializer, de};
use time::{
    Date, OffsetDateTime,
    format_description::well_known::{Iso8601, Rfc3339},
};

use crate::input::{Result, file, https};
use crate::provenance::{DomainSources, SourcePair};

const MAX_CONFIG: usize = 64 * 1024;
pub const MAX_DOMAINS: usize = 32;
const MAX_CHILD_NAMES: usize = 16;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Ord, PartialOrd, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Dns,
    Ct,
    Edge,
    Security,
}

impl Check {
    pub const ALL: [Self; 4] = [Self::Dns, Self::Ct, Self::Edge, Self::Security];

    pub fn name(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Ct => "ct",
            Self::Edge => "edge",
            Self::Security => "security",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub database: PathBuf,
    pub health: Option<HealthAdapter>,
    pub dns_interval_seconds: Option<u64>,
    pub ct_interval_seconds: Option<u64>,
    pub security_interval_seconds: Option<u64>,
    pub edge_interval_seconds: Option<u64>,
    pub edge_manifest: Option<PathBuf>,
    pub edge_evidence_sources: Option<SourcePair>,
    #[serde(default)]
    pub domains: Vec<Domain>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HealthAdapter {
    Http { listen: SocketAddr },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    pub name: String,
    pub rdap_base: Option<String>,
    pub rdap_approval: Option<PathBuf>,
    #[serde(default)]
    pub security: DomainSecurity,
    pub ct_reference: Option<Reference>,
    #[serde(default)]
    pub evidence_sources: DomainSources,
    #[serde(default = "enabled")]
    pub dns: bool,
    #[serde(default)]
    pub ct: bool,
    #[serde(default)]
    pub txt_names: Vec<String>,
    #[serde(default)]
    pub subdomains: Vec<String>,
    #[serde(default)]
    pub allowed_wildcards: BTreeSet<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainSecurity {
    pub sends_mail: Option<bool>,
    pub dkim_selectors: BTreeSet<String>,
    pub approved_cas: Option<BTreeSet<String>>,
    pub registry_lock_required: bool,
    pub quad9_reputation: bool,
    pub hsts: bool,
    pub registrar_expiry: Option<RegistrarExpiry>,
    pub mta_sts_sha256: Option<String>,
    #[serde(deserialize_with = "quarantine_date")]
    pub dmarc_quarantine_until: Option<Date>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrarExpiry {
    pub rdap_base: String,
    #[serde(deserialize_with = "approved_expiry")]
    pub approved: OffsetDateTime,
}

fn approved_expiry<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<OffsetDateTime, D::Error> {
    let raw = String::deserialize(input)?;
    OffsetDateTime::parse(&raw, &Rfc3339).map_err(|_| de::Error::custom("invalid_registrar_expiry"))
}

fn quarantine_date<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Date>, D::Error> {
    let raw = String::deserialize(input)?;
    Date::parse(&raw, &Iso8601::DEFAULT)
        .ok()
        .filter(|date| date.year() > 0 && date.to_string() == raw)
        .map(Some)
        .ok_or_else(|| de::Error::custom("invalid_dmarc_quarantine_until"))
}

impl DomainSecurity {
    fn validate(&self, apex: &str) -> Result<()> {
        if self.dkim_selectors.len() > 8
            || self.sends_mail == Some(false) && !self.dkim_selectors.is_empty()
            || self.dkim_selectors.iter().any(|s| {
                dns_name(s, false).as_ref() != Ok(s)
                    || dns_name(&format!("{s}._domainkey.{apex}"), true).is_err()
            })
            || self.approved_cas.as_ref().is_some_and(|names| {
                names.len() > 32 || names.iter().any(|s| dns_name(s, false).as_ref() != Ok(s))
            })
            || self
                .mta_sts_sha256
                .as_deref()
                .is_some_and(|s| !crate::edge::valid_digest(s))
        {
            return Err("invalid_domain_security");
        }
        Ok(())
    }
}

/// An operator-selected source, fetched anonymously or read from a local artifact.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reference {
    File(PathBuf),
    Url(String),
}

impl Reference {
    fn prepare(&mut self, directory: &Path, primary_host: &str) -> Result<()> {
        match self {
            Self::File(path) if !path.as_os_str().is_empty() => *path = directory.join(&*path),
            Self::Url(raw) => {
                let url = https(raw)?;
                if url.host_str().unwrap_or_default().trim_end_matches('.')
                    == primary_host.trim_end_matches('.')
                {
                    return Err("reference_matches_primary");
                }
            }
            _ => return Err("invalid_reference"),
        }
        Ok(())
    }
}

fn enabled() -> bool {
    true
}

pub fn dns_name(raw: &str, underscores: bool) -> Result<String> {
    let name = raw.trim_suffix('.');
    if !name.is_ascii()
        || name.len() > 253
        || name.split('.').count() > 32
        || !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || byte == b'-' || (underscores && byte == b'_')
                })
        })
    {
        return Err("invalid_dns_name");
    }
    Ok(name.to_ascii_lowercase())
}

pub fn in_domain(name: &str, apex: &str) -> bool {
    name == apex
        || name
            .strip_suffix(apex)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn prepare_child_names(names: &mut [String], apex: &str, invalid: &'static str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        *name = dns_name(name, true)?;
        if name == apex || !in_domain(name, apex) || !seen.insert(name.clone()) {
            return Err(invalid);
        }
    }
    Ok(())
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = file(path, MAX_CONFIG)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "invalid_config")?;
        let mut config: Self = toml::from_str(text).map_err(|_| "invalid_config")?;
        let directory = path.parent().ok_or("invalid_config_path")?;
        let database = directory.join(&config.database);
        if config.health.as_ref().is_some_and(|adapter| match adapter {
            HealthAdapter::Http { listen } => !listen.ip().is_loopback() || listen.port() == 0,
        }) || config.database.as_os_str().is_empty()
            || config.database == Path::new(":memory:")
            || [&config.database, &database]
                .into_iter()
                .any(|path| path.as_os_str().as_encoded_bytes().starts_with(b"file:"))
            || config.domains.len() > MAX_DOMAINS
            || !Check::ALL
                .iter()
                .any(|check| config.interval(*check).is_some())
            || Check::ALL
                .iter()
                .filter_map(|check| config.interval(*check))
                .any(|interval| !(1..=86_400).contains(&interval.as_secs()))
            || config.interval(Check::Edge).is_some() != config.edge_manifest.is_some()
        {
            return Err("invalid_config_limits_or_checks");
        }
        if let Some(pair) = &config.edge_evidence_sources {
            pair.validate()?;
        }
        let mut seen = BTreeSet::new();
        for domain in &mut config.domains {
            domain.prepare(directory, &mut seen)?;
        }
        for check in [Check::Dns, Check::Ct, Check::Security] {
            if config.interval(check).is_some()
                && !config.domains.iter().any(|domain| domain.enabled(check))
            {
                return Err("enabled_check_has_no_domains");
            }
        }
        config.database = database;
        config.edge_manifest = config.edge_manifest.map(|path| directory.join(path));
        Ok(config)
    }

    pub fn interval(&self, check: Check) -> Option<Duration> {
        match check {
            Check::Dns => self.dns_interval_seconds,
            Check::Ct => self.ct_interval_seconds,
            Check::Edge => self.edge_interval_seconds,
            Check::Security => self.security_interval_seconds.or_else(|| {
                (!self.domains.is_empty()).then_some(
                    self.dns_interval_seconds
                        .or(self.ct_interval_seconds)
                        .unwrap_or(900),
                )
            }),
        }
        .map(Duration::from_secs)
    }
}

impl Domain {
    pub fn for_review(name: String) -> Result<Self> {
        let table = toml::Table::from_iter([("name".to_owned(), toml::Value::String(name))]);
        let mut domain: Self = table.try_into().map_err(|_| "invalid_config")?;
        domain.prepare(Path::new(""), &mut BTreeSet::new())?;
        Ok(domain)
    }

    fn prepare(&mut self, directory: &Path, seen: &mut BTreeSet<String>) -> Result<()> {
        self.name = dns_name(&self.name, false)?;
        if let Some(base) = &self.rdap_base
            && https(base)?.query().is_some()
        {
            return Err("invalid_domain_config");
        }
        if let Some(approval) = &mut self.rdap_approval {
            if approval.as_os_str().is_empty() || self.rdap_base.is_none() {
                return Err("invalid_rdap_approval");
            }
            *approval = directory.join(&*approval);
        }
        if self.security.registry_lock_required && self.rdap_base.is_none() {
            return Err("invalid_domain_security");
        }
        if let Some(expiry) = &self.security.registrar_expiry
            && (self.rdap_base.is_some() || https(&expiry.rdap_base)?.query().is_some())
        {
            return Err("invalid_registrar_expiry");
        }
        self.security.validate(&self.name)?;
        self.evidence_sources.validate()?;
        if let Some(reference) = &mut self.ct_reference {
            reference.prepare(directory, "api.certspotter.com")?;
        }
        if !self.name.contains('.')
            || !seen.insert(self.name.clone())
            || self.txt_names.len() > MAX_CHILD_NAMES
            || self.subdomains.len() > MAX_CHILD_NAMES
            || self.allowed_wildcards.len() > 32
        {
            return Err("invalid_domain_config");
        }
        prepare_child_names(&mut self.txt_names, &self.name, "invalid_txt_name")?;
        prepare_child_names(&mut self.subdomains, &self.name, "invalid_subdomain")?;
        if self.security.hsts {
            for host in std::iter::once(&self.name).chain(&self.subdomains) {
                // URL parsing can turn numeric DNS labels into literal IPs,
                // bypassing the public-host resolver. HSTS requires a DNS name.
                if host.contains('_') || https(&format!("https://{host}/"))?.domain() != Some(host)
                {
                    return Err("invalid_hsts_host");
                }
            }
        }
        let wildcards = std::mem::take(&mut self.allowed_wildcards);
        for wildcard in wildcards {
            let base = wildcard.strip_prefix("*.").ok_or("invalid_wildcard")?;
            let base = dns_name(base, false)?;
            if !in_domain(&base, &self.name) || !self.allowed_wildcards.insert(base) {
                return Err("invalid_wildcard");
            }
        }
        Ok(())
    }

    pub fn enabled(&self, check: Check) -> bool {
        match check {
            Check::Dns => self.dns,
            Check::Ct => self.ct,
            Check::Edge => false,
            Check::Security => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_name_enforces_label_count() {
        let name = ["a"; 32].join(".");
        assert_eq!(
            dns_name(&format!("{name}.a"), false),
            Err("invalid_dns_name")
        );
        assert_eq!(dns_name(&name, false), Ok(name));
    }

    #[test]
    fn dns_name_enforces_label_length() {
        let label = "a".repeat(63);
        assert_eq!(
            dns_name(&format!("{label}a.test"), false),
            Err("invalid_dns_name")
        );
        let name = format!("{label}.test");
        assert_eq!(dns_name(&name, false), Ok(name));
    }

    #[test]
    fn dns_name_rejects_trailing_hyphens_and_non_ascii() {
        for name in ["mail-.example.test", "bücher.example"] {
            assert_eq!(dns_name(name, false), Err("invalid_dns_name"), "{name}");
        }
    }

    #[test]
    fn review_domain_settings_match_a_minimal_config()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("minimal.toml");
        std::fs::write(
            &path,
            "database = 'unused.sqlite'\n[[domains]]\nname = 'Example.Test.'\n",
        )?;
        let config = Config::read(&path)?;
        let configured = config.domains.first().ok_or("missing_domain_fixture")?;
        let domain = Domain::for_review("Example.Test.".into())?;
        assert_eq!(domain.name, "example.test");
        assert_eq!(domain.name, configured.name);
        assert_eq!(domain.rdap_base, configured.rdap_base);
        assert_eq!(domain.rdap_approval, configured.rdap_approval);
        assert!(domain.ct_reference.is_none() && configured.ct_reference.is_none());
        assert_eq!(domain.dns, configured.dns);
        assert_eq!(domain.ct, configured.ct);
        assert_eq!(domain.txt_names, configured.txt_names);
        assert_eq!(domain.subdomains, configured.subdomains);
        assert_eq!(domain.allowed_wildcards, configured.allowed_wildcards);
        assert_eq!(domain.security.sends_mail, configured.security.sends_mail);
        assert!(!domain.security.quad9_reputation);
        assert!(!configured.security.quad9_reputation);
        assert_eq!(
            domain.security.dkim_selectors,
            configured.security.dkim_selectors
        );
        assert_eq!(
            domain.security.approved_cas,
            configured.security.approved_cas
        );
        assert_eq!(
            domain.security.registry_lock_required,
            configured.security.registry_lock_required
        );
        assert_eq!(
            domain.security.mta_sts_sha256,
            configured.security.mta_sts_sha256
        );
        assert_eq!(
            domain.security.dmarc_quarantine_until,
            configured.security.dmarc_quarantine_until
        );
        Ok(())
    }

    #[test]
    fn database_requires_a_durable_path_with_or_without_a_config_directory()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let bare = tempfile::NamedTempFile::new_in(".")?;
        let bare_path = Path::new(bare.path().file_name().ok_or("fixture_filename")?);
        let directory = tempfile::tempdir()?;
        let nested = directory.path().join("config.toml");
        for path in [bare_path, nested.as_path()] {
            for database in [
                ":memory:",
                "file:state.sqlite",
                "file::memory:",
                "file:state.sqlite?mode=memory",
                "state.sqlite",
                "data/state.sqlite",
            ] {
                std::fs::write(
                    path,
                    format!("database = '{database}'\n[[domains]]\nname = 'example.test'\n"),
                )?;
                let config = Config::read(path);
                if database == ":memory:" || database.starts_with("file:") {
                    assert_eq!(config.err(), Some("invalid_config_limits_or_checks"));
                } else {
                    assert_eq!(config?.database, path.with_file_name(database));
                }
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn database_rejects_a_resolved_uri_path() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::Builder::new().prefix("file:").tempdir_in(".")?;
        let name = directory
            .path()
            .file_name()
            .ok_or("fixture_directory_name")?;
        let config = Path::new(name).join("config.toml");
        std::fs::write(
            &config,
            "database = 'state.sqlite'\n[[domains]]\nname = 'example.test'\n",
        )?;
        assert_eq!(
            Config::read(&config).err(),
            Some("invalid_config_limits_or_checks")
        );
        let absolute = config.canonicalize()?;
        assert_eq!(
            Config::read(&absolute)?.database,
            absolute.with_file_name("state.sqlite")
        );
        Ok(())
    }

    #[test]
    fn subdomain_watchlist_is_scoped_normalized_and_bounded()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("watcher.toml");
        let base = "database='state.sqlite'\ndns_interval_seconds=60\n[[domains]]\nname='example.test'\nrdap_base='https://registry.test/'\ntxt_names=['api.ops.example.test']\n";
        let load = |extra: &str| {
            std::fs::write(&path, format!("{base}{extra}")).map_err(|_| "fixture_config")?;
            Config::read(&path)
        };
        assert!(load("")?.domains[0].subdomains.is_empty());
        assert!(!load("")?.domains[0].security.quad9_reputation);
        assert!(
            load("security.quad9_reputation=true")?.domains[0]
                .security
                .quad9_reputation
        );
        assert!(!load("")?.domains[0].security.hsts);
        assert!(load("security.hsts=true")?.domains[0].security.hsts);
        assert!(load("subdomains=['_service.example.test']").is_ok());
        assert_eq!(
            load("subdomains=['_service.example.test']\nsecurity.hsts=true").err(),
            Some("invalid_hsts_host")
        );
        let nested = load("subdomains=['API.ops.Example.Test.']")?;
        assert_eq!(nested.domains[0].subdomains, ["api.ops.example.test"]);
        for invalid in [
            "'example.test'",
            "'notexample.test'",
            "'api'",
            "'*.example.test'",
            "'api.example.test', 'API.EXAMPLE.TEST.'",
        ] {
            assert!(load(&format!("subdomains=[{invalid}]")).is_err());
        }
        let names = (0..MAX_CHILD_NAMES)
            .map(|n| format!("'s{n}.example.test'"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            load(&format!("subdomains=[{names}]"))?.domains[0]
                .subdomains
                .len(),
            MAX_CHILD_NAMES
        );
        assert_eq!(
            load(&format!("subdomains=[{names},'one-more.example.test']")).err(),
            Some("invalid_domain_config")
        );
        Ok(())
    }

    #[test]
    fn hsts_requires_a_dns_host() -> Result<()> {
        for raw in ["127.1", "0x7f.0.0.1", "8.8.8.8", "xn--a.test"] {
            let mut domain = Domain::for_review(raw.to_owned())?;
            domain.security.hsts = true;
            assert!(domain.prepare(Path::new(""), &mut BTreeSet::new()).is_err());
        }
        Ok(())
    }

    #[test]
    fn domain_security_rejects_excess_or_conflicting_selectors() {
        let mut policy = DomainSecurity {
            dkim_selectors: (0..8).map(|i| format!("key{i}")).collect(),
            ..Default::default()
        };
        assert_eq!(policy.validate("example.test"), Ok(()));
        policy.dkim_selectors.insert("ninth".into());
        assert_eq!(
            policy.validate("example.test"),
            Err("invalid_domain_security")
        );
        policy.dkim_selectors.remove("ninth");
        policy.sends_mail = Some(false);
        assert_eq!(
            policy.validate("example.test"),
            Err("invalid_domain_security")
        );
        policy.dkim_selectors.clear();
        policy.mta_sts_sha256 = Some("sentinel-secret".into());
        assert_eq!(
            policy.validate("example.test"),
            Err("invalid_domain_security")
        );
    }

    #[test]
    fn quarantine_expiry_is_an_explicit_calendar_date() -> std::result::Result<(), toml::de::Error>
    {
        let original: DomainSecurity = toml::from_str("sends_mail = true")?;
        assert_eq!(original.dmarc_quarantine_until, None);
        let staged: DomainSecurity = toml::from_str("dmarc_quarantine_until = '2028-02-29'")?;
        assert_eq!(
            staged
                .dmarc_quarantine_until
                .map(|d| d.to_string())
                .as_deref(),
            Some("2028-02-29")
        );
        for input in [
            "'2027-02-29'",
            "'2028-2-29'",
            "'2028-02-29T00:00:00Z'",
            "'2028-060'",
            "2028-02-29",
        ] {
            assert!(
                toml::from_str::<DomainSecurity>(&format!("dmarc_quarantine_until = {input}"))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn a_second_path_or_trailing_dot_cannot_create_an_independent_source() {
        for url in [
            "https://API.CERTSPOTTER.COM/other",
            "https://api.certspotter.com./other?sentinel=secret",
        ] {
            let mut reference = Reference::Url(url.to_owned());
            assert_eq!(
                reference.prepare(Path::new("."), "api.certspotter.com"),
                Err("reference_matches_primary")
            );
        }
    }

    #[test]
    fn health_adapter_is_optional_and_loopback_only()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let config = directory.path().join("watcher.toml");
        let base =
            "database = 'state.sqlite'\nedge_interval_seconds = 60\nedge_manifest = 'edge.json'\n";
        std::fs::write(&config, base)?;
        assert!(Config::read(&config)?.health.is_none());
        for address in ["0.0.0.0:8080", "[::]:8080", "127.0.0.1:0"] {
            std::fs::write(
                &config,
                format!("{base}[health]\nkind='http'\nlisten='{address}'\n"),
            )?;
            assert_eq!(
                Config::read(&config).err(),
                Some("invalid_config_limits_or_checks")
            );
        }
        std::fs::write(
            &config,
            format!("{base}[health]\nkind='http'\nlisten='[::1]:8080'\n"),
        )?;
        assert!(matches!(
            Config::read(&config)?.health,
            Some(HealthAdapter::Http { .. })
        ));
        Ok(())
    }

    #[test]
    fn registrar_expiry_needs_a_reviewed_instant_and_excludes_registry_checks()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let config = directory.path().join("watcher.toml");
        let base = "database='state.sqlite'\n[[domains]]\nname='example.test'\n";
        let policy = "security.registrar_expiry={rdap_base='https://registrar.test/v1/',approved='2028-02-29T01:00:00+01:00'}\n";
        std::fs::write(&config, format!("{base}{policy}"))?;
        let parsed = Config::read(&config)?;
        let domain = &parsed.domains[0];
        let expiry = domain
            .security
            .registrar_expiry
            .as_ref()
            .ok_or("missing_expiry")?;
        assert_eq!(expiry.approved.unix_timestamp(), 1_835_395_200);
        assert!(domain.rdap_base.is_none() && domain.rdap_approval.is_none());
        for extra in [
            "rdap_base='https://registry.test/'",
            "rdap_approval='approved.json'",
            "security.registry_lock_required=true",
        ] {
            std::fs::write(&config, format!("{base}{policy}{extra}"))?;
            assert!(Config::read(&config).is_err());
        }
        for invalid in [
            policy.replace("2028-02-29T01:00:00+01:00", "2028-02-29"),
            policy.replace("2028-02-29", "2027-02-29"),
            policy.replace("https:", "http:"),
            policy.replace("/v1/", "/v1/?key=sentinel-secret"),
            policy.replace("registrar.test", "127.0.0.1"),
            "security.registrar_expiry={rdap_base='https://registrar.test/'}".to_owned(),
        ] {
            std::fs::write(&config, format!("{base}{invalid}"))?;
            let error = Config::read(&config).err().ok_or("fixture_should_fail")?;
            assert!(!error.contains("sentinel-secret"));
        }
        Ok(())
    }

    #[test]
    fn registration_evidence_and_registry_lock_require_a_registry_endpoint()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let config = directory.path().join("watcher.toml");
        let base =
            "database='state.sqlite'\ndns_interval_seconds=60\n[[domains]]\nname='example.test'\n";
        std::fs::write(&config, base)?;
        assert_eq!(Config::read(&config)?.domains[0].rdap_base, None);
        std::fs::write(&config, format!("{base}rdap_approval='approved.json'\n"))?;
        assert_eq!(Config::read(&config).err(), Some("invalid_rdap_approval"));
        std::fs::write(
            &config,
            format!("{base}security.registry_lock_required=true\n"),
        )?;
        assert_eq!(Config::read(&config).err(), Some("invalid_domain_security"));
        Ok(())
    }
}
