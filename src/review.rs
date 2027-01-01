use std::io::{self, Write};

use serde::Serialize;
use serde_json::Value;

use crate::config::{Check, Config, Domain, dns_name};
use crate::input::Result;
use crate::provenance::ReviewSources;
use crate::report::Target;

#[derive(Serialize)]
pub struct JsonReport<'a> {
    #[serde(flatten)]
    target: &'a Target,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quad9_reputation_scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hsts_scope: Option<&'static str>,
    evidence_sources: ReviewSources,
}

fn find_domain<'a>(domains: &'a [Domain], target: &Target) -> Result<&'a Domain> {
    domains
        .iter()
        .find(|domain| Some(domain.name.as_str()) == target.host.as_deref())
        .ok_or("review_target_unconfigured")
}

pub fn json_reports<'a>(
    domains: &[Domain],
    config: Option<&Config>,
    targets: &'a [Target],
) -> Result<Vec<JsonReport<'a>>> {
    targets
        .iter()
        .map(|target| {
            let domain = find_domain(domains, target)?;
            Ok(JsonReport {
                target,
                registration_scope: domain
                    .security
                    .registrar_expiry
                    .as_ref()
                    .map(|_| "registrar_expiry_only"),
                quad9_reputation_scope: domain
                    .security
                    .quad9_reputation
                    .then_some("apex_and_configured_subdomains"),
                hsts_scope: domain
                    .security
                    .hsts
                    .then_some("apex_and_configured_subdomains"),
                evidence_sources: ReviewSources::new(domain, config),
            })
        })
        .collect()
}

pub fn write(
    output: &mut impl Write,
    domains: &[Domain],
    config: Option<&Config>,
    targets: &[Target],
) -> Result<()> {
    writeln!(output, "Domain hardening checklist").map_err(|_| "output_write")?;
    writeln!(
        output,
        "One-time public drift snapshot. Verify controls independently before approving changes."
    )
    .map_err(|_| "output_write")?;
    for target in targets {
        let domain = find_domain(domains, target)?;
        // Project the review schema so the guide also accepts results without staged
        // DMARC or structured evidence. Render only the fields used by the checklist.
        let observed = serde_json::to_value(target).map_err(|_| "output_write")?;
        write_domain(output, config, domain, &observed).map_err(|_| "output_write")?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    MailAuth,
    Dmarc,
    Dnssec,
    Reputation,
    Caa,
    Hsts,
    Sts,
    Rdap,
    Other,
}

fn control(code: &str, detail: &Value, host: &str) -> Control {
    if code.starts_with("spf_") || code.starts_with("dkim_") || code == "mail_records_changed" {
        Control::MailAuth
    } else if code.starts_with("dmarc_") {
        Control::Dmarc
    } else if code.starts_with("dnssec_") {
        Control::Dnssec
    } else if code.starts_with("quad9_") {
        Control::Reputation
    } else if code.starts_with("caa_") {
        Control::Caa
    } else if code.starts_with("hsts_") {
        Control::Hsts
    } else if code.starts_with("mta_sts_") {
        Control::Sts
    } else if code.starts_with("rdap_")
        || matches!(
            code,
            "domain_transfer_unlocked" | "registry_lock_incomplete" | "registration_required"
        )
    {
        Control::Rdap
    } else {
        let owner = detail["owner"].as_str().unwrap_or_default();
        match detail["record_type"].as_str() {
            Some("SOA") => Control::Dnssec,
            Some("CAA") => Control::Caa,
            Some("MX") => Control::Sts,
            Some("TXT") if owner.starts_with("_dmarc.") => Control::Dmarc,
            Some("TXT") if owner.starts_with("_mta-sts.") => Control::Sts,
            Some("TXT") if owner == host || owner.contains("._domainkey.") => Control::MailAuth,
            _ => Control::Other,
        }
    }
}

fn items(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

struct Checklist<'a, W> {
    output: &'a mut W,
    findings: &'a [Value],
    errors: &'a [Value],
    host: &'a str,
    number: u8,
}

impl<W: Write> Checklist<'_, W> {
    fn step(&mut self, title: &str, owner: &str) -> io::Result<()> {
        self.number += 1;
        writeln!(self.output, "{}. {title} — {owner}", self.number)
    }

    fn guidance(&mut self, next: &str, verify: &str) -> io::Result<()> {
        writeln!(self.output, "   Next — {next}\n   Verify — {verify}")
    }

    fn evidence(&mut self, section: Control) -> io::Result<()> {
        for finding in self.findings {
            let code = finding["code"].as_str().unwrap_or_default();
            if control(code, &finding["details"][0], self.host) != section {
                continue;
            }
            let status = match finding["drift"].as_bool() {
                Some(true) if section == Control::Hsts => "High",
                Some(true) => "Finding",
                _ if self.errors.iter().any(|error| error.as_str() == Some(code)) => "Coverage",
                Some(false) if code == "hsts_short_max_age" => "Warning",
                _ => "Informational",
            };
            let count = finding["count"].as_u64().unwrap_or_default();
            write!(self.output, "   {status} — {code} ({count})")?;
            if let Some(owner) = record_name(&finding["record_name"]) {
                write!(self.output, " at {owner}")?;
            }
            writeln!(self.output)?;
            for detail in items(&finding["details"]) {
                write_detail(self.output, detail)?;
            }
            if let Some(omitted) = finding["details_omitted"].as_u64() {
                writeln!(
                    self.output,
                    "     Evidence omitted by scan limit: {omitted}"
                )?;
            }
        }
        for code in self.errors.iter().filter_map(Value::as_str) {
            if control(code, &Value::Null, self.host) == section
                && !self.findings.iter().any(|finding| {
                    finding["code"].as_str() == Some(code) && finding["drift"] == false
                })
            {
                writeln!(self.output, "   Coverage — {code}")?;
            }
        }
        Ok(())
    }
}

fn record_name(value: &Value) -> Option<&str> {
    value.as_str().filter(|name| {
        *name == "." || !name.contains("._report._dmarc.") && dns_name(name, true).is_ok()
    })
}

fn token(value: &Value) -> Option<&str> {
    value.as_str().filter(|token| {
        (1..=64).contains(&token.len())
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

fn write_detail(output: &mut impl Write, detail: &Value) -> io::Result<()> {
    let Some(owner) = record_name(&detail["owner"]) else {
        return Ok(());
    };
    match detail["kind"].as_str() {
        Some("hsts") => {
            if let Some(age) = detail["max_age_seconds"].as_u64() {
                writeln!(output, "     {owner} HSTS max-age={age} seconds")?;
            }
            Ok(())
        }
        Some("lookup") => {
            write!(output, "     {owner}")?;
            if let Some(record_type) = token(&detail["record_type"]) {
                write!(output, " {record_type}")?;
            }
            if let Some(outcome) = token(&detail["outcome"]) {
                write!(output, " ({outcome})")?;
            }
            if let Some(terminal) = record_name(&detail["terminal"]).filter(|name| *name != owner) {
                write!(output, ", terminal {terminal}")?;
            }
            if let Some(zone) = record_name(&detail["authority_zone"]) {
                write!(output, ", authority zone {zone}")?;
            }
            writeln!(output)?;
            for alias in items(&detail["aliases"]).iter().filter_map(record_name) {
                writeln!(output, "       Alias hop: {alias}")?;
            }
            if let Some(omitted) = detail["aliases_omitted"].as_u64() {
                writeln!(output, "       Alias hops omitted by scan limit: {omitted}")?;
            }
            for source in items(&detail["sources"]) {
                if let (Some(server), Some(outcome)) =
                    (record_name(&source["server"]), token(&source["outcome"]))
                {
                    writeln!(output, "       {server}: {outcome}")?;
                }
            }
            Ok(())
        }
        Some("caa") => {
            write!(output, "     {owner} CAA")?;
            if let Some(policy) = record_name(&detail["policy_owner"]).filter(|name| *name != owner)
            {
                write!(output, ", effective owner {policy}")?;
            }
            let property = &detail["property"];
            if let Some(tag) = token(&property["tag"]) {
                write!(output, ", {tag}")?;
            }
            if let Some(issuer) = record_name(&property["issuer"]) {
                write!(output, " {issuer}")?;
            }
            if let Some(disposition) = token(&property["disposition"]) {
                write!(output, " ({disposition})")?;
            }
            writeln!(output)
        }
        Some("mail") => {
            write!(output, "     {owner} TXT")?;
            if let Some(reason) = token(&detail["reason"]) {
                write!(output, " ({reason})")?;
            }
            writeln!(output)
        }
        _ => Ok(()),
    }
}

fn write_domain(
    output: &mut impl Write,
    config: Option<&Config>,
    domain: &Domain,
    observed: &Value,
) -> io::Result<()> {
    let host = &domain.name;
    let mut list = Checklist {
        output,
        findings: items(&observed["findings"]),
        errors: items(&observed["coverage_errors"]),
        host,
        number: 0,
    };
    writeln!(list.output, "\n{host}")?;
    ReviewSources::new(domain, config).write(list.output)?;
    if list.findings.iter().any(|finding| finding["drift"] == true) {
        writeln!(list.output, "Public scan — findings reported.")?;
    } else {
        writeln!(list.output, "Public scan — no confirmed findings reported.")?;
    }
    if !list.errors.is_empty() {
        writeln!(
            list.output,
            "Coverage is incomplete. Restore coverage and rerun the review."
        )?;
    }
    list.evidence(Control::Other)?;

    write_mail(&mut list, domain, &observed["dmarc_stage"])?;

    list.step("Verify DNSSEC", "DNS and registrar operators")?;
    writeln!(list.output, "   Public scan scope — {host} SOA validation.")?;
    list.evidence(Control::Dnssec)?;
    list.guidance(
        "Compare the published delegation with the approved signing and rollover plan.",
        "Confirm a validating resolver authenticates the SOA and the parent DS matches the intended DNSKEY.",
    )?;

    list.step(
        "Review protective DNS reputation",
        "domain and security operators",
    )?;
    if domain.security.quad9_reputation {
        writeln!(
            list.output,
            "   Public scan scope — Quad9 threat-blocking DNS for the apex and {} configured subdomains.",
            domain.subdomains.len()
        )?;
        list.evidence(Control::Reputation)?;
    } else {
        writeln!(list.output, "   Skipped: quad9_reputation is not enabled.")?;
    }
    list.guidance(
        "Investigate a policy block with Quad9 and review the domain for abuse or misclassification.",
        "A provider observation is not proof of compromise or safety; compare with independent evidence.",
    )?;

    list.step("Confirm certificate issuers", "TLS and DNS operators")?;
    writeln!(
        list.output,
        "   Public scan scope — effective CAA for {host}."
    )?;
    if let Some(issuers) = &domain.security.approved_cas {
        writeln!(
            list.output,
            "   Local approved_cas entries: {}.",
            issuers.len()
        )?;
    } else {
        writeln!(
            list.output,
            "   No approved_cas list supplied. Issuer approval requires independent proof."
        )?;
    }
    list.evidence(Control::Caa)?;
    list.guidance(
        "Inventory actual issuers and renewal paths for each certificate name, including wildcards, managed services and backup issuers.",
        "Reconcile CA identifiers with issuance logs and a renewal record or controlled renewal test for each primary and backup path before restricting issue or issuewild. Use explicit denial only for names that need no issuance.",
    )?;

    list.step(
        "Review HTTP Strict Transport Security",
        "web and TLS operators",
    )?;
    if domain.security.hsts {
        writeln!(
            list.output,
            "   Public scan scope — first HTTPS response to GET / on {host} and {} configured subdomains.",
            domain.subdomains.len()
        )?;
        list.evidence(Control::Hsts)?;
        list.guidance(
            "Serve one Strict-Transport-Security header on each host, including HTTPS redirects. Increase max-age in stages toward at least one year.",
            "Check each host before following redirects. Verify HTTPS support across the entire subtree before enabling includeSubDomains.",
        )?;
    } else {
        writeln!(
            list.output,
            "   HSTS check skipped. Set hsts = true only if the apex and listed subdomains serve HTTPS."
        )?;
    }

    list.step("Review inbound MTA-STS", "receiving mail and DNS operators")?;
    writeln!(
        list.output,
        "   Record scope — {host} MX and _mta-sts.{host} TXT. Policy host mta-sts.{host}."
    )?;
    list.evidence(Control::Sts)?;
    list.guidance(
        "Decide whether to deploy MTA-STS for receiving MX hosts. An absent advertisement without an expected policy is informational.",
        "If in use, compare the HTTPS policy bytes at /.well-known/mta-sts.txt with an independently approved digest. Confirm enforce mode and MX coverage.",
    )?;

    write_registration(&mut list, domain)?;
    write_optional(&mut list, config, domain)
}

fn write_mail(
    list: &mut Checklist<'_, impl Write>,
    domain: &Domain,
    stage: &Value,
) -> io::Result<()> {
    let host = &domain.name;
    let role = domain.security.sends_mail;
    list.step("Confirm the outbound mail role", "domain and mail owners")?;
    match role {
        Some(true) => writeln!(
            list.output,
            "   Declared role — confirmed sending (sends_mail = true)."
        )?,
        Some(false) => writeln!(
            list.output,
            "   Declared role — confirmed non-sending (sends_mail = false)."
        )?,
        None => writeln!(
            list.output,
            "   Role unknown: sends_mail is unset. SPF can guide DNS checks, while the mail owner confirms intent."
        )?,
    }
    list.guidance(
        "Inventory actual senders and sending subdomains, including SaaS, transactional jobs and infrequent campaigns. Record each owner and sending cadence.",
        "Reconcile service configurations and outbound logs across the slowest sending cycle, then record the owner-confirmed role in sends_mail.",
    )?;

    list.step("Verify SPF and DKIM", "sending mail and DNS operators")?;
    writeln!(
        list.output,
        "   Record scope — {host} SPF TXT and configured DKIM selector TXT owners."
    )?;
    for selector in &domain.security.dkim_selectors {
        writeln!(
            list.output,
            "   Configured selector: {selector}._domainkey.{host}."
        )?;
    }
    list.evidence(Control::MailAuth)?;
    match role {
        Some(true) => {
            if domain.security.dkim_selectors.is_empty() {
                writeln!(
                    list.output,
                    "   DKIM selector coverage awaits an inventory."
                )?;
            }
            list.guidance(
                "Reconcile allowed SPF senders and DKIM selectors with the sending inventory.",
                "Use received message headers from each sender. Check SPF and its MAIL FROM alignment, DKIM and its d= alignment with From, and a DMARC pass via at least one aligned method.",
            )?;
        }
        Some(false) => {
            writeln!(
                list.output,
                "   DKIM message and selector checks are skipped for declared non-sending domains."
            )?;
            list.guidance(
                "After confirming no senders, use a single v=spf1 -all at the apex.",
                "Compare the published SPF answer with the approved deny-all policy and check inventory and outbound logs for exceptions.",
            )?;
        }
        None => {
            list.guidance(
                "Resolve the mail role before changing SPF or DKIM. Confirm selector coverage with the mail owner.",
                "For discovered senders, inspect received headers for SPF and DKIM results and alignment with From. Confirm deny-all is safe with outbound records before using it.",
            )?;
        }
    }

    list.step(
        "Review DMARC enforcement",
        "mail and aggregate report owners",
    )?;
    writeln!(list.output, "   Record scope — _dmarc.{host} TXT.")?;
    list.evidence(Control::Dmarc)?;
    write_stage(list.output, stage)?;
    match role {
        Some(true) => {
            writeln!(
                list.output,
                "   Report receipt and processing await independent proof."
            )?;
            if stage["status"] == "target_met" {
                writeln!(
                    list.output,
                    "   Next — ask the mail owner to review delivery and alignment under the published reject policy."
                )?;
            } else {
                writeln!(
                    list.output,
                    "   Next — have the mail owner approve policy promotion only after the sender inventory, alignment and report receipt are verified."
                )?;
            }
            writeln!(
                list.output,
                "   Verify — confirm aggregate reports arrive and are processed through the slowest sending cycle. Match legitimate traffic and alignment results to the inventory and investigate failures."
            )
        }
        Some(false) => {
            list.guidance(
                "Use full p=reject after the owner confirms there are no senders. Aggregate report receipt is optional for this role.",
                "Compare the published policy with the approved non-sending policy and confirm there are no legitimate exceptions.",
            )
        }
        None => {
            list.guidance(
                "Hold policy promotion until the mail owner confirms the role and scope.",
                "If the domain sends, check alignment and actual aggregate report receipt across the slowest sending cycle before promotion.",
            )
        }
    }
}

fn write_stage(output: &mut impl Write, stage: &Value) -> io::Result<()> {
    let (Some("reject"), Some(date), Some(status)) = (
        stage["target"].as_str(),
        stage["expires_on"].as_str(),
        stage["status"].as_str(),
    ) else {
        return Ok(());
    };
    let action = match status {
        "active" => "Track the deadline while collecting rollout evidence.",
        "target_met" => "Reject is published. Check mail and report delivery independently.",
        "expired" => "Escalate the expired quarantine approval to the mail owner.",
        "unmet" => {
            "Compare the published policy with the approved stage and investigate the mismatch."
        }
        "unverified" => {
            "Resolve policy or report authorization coverage before relying on the stage."
        }
        _ => return Ok(()),
    };
    if date.len() == 10
        && date
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
    {
        writeln!(
            output,
            "   DMARC stage — {status}, target reject, expires {date} UTC. {action}"
        )?;
    }
    Ok(())
}

fn write_registration(list: &mut Checklist<'_, impl Write>, domain: &Domain) -> io::Result<()> {
    list.step(
        "Verify registration and account controls",
        "registrar account owner",
    )?;
    if domain.security.registrar_expiry.is_some() {
        writeln!(
            list.output,
            "   Registrar expiry only. Full registration and lock checks are unavailable."
        )?;
    } else if domain.rdap_base.is_none() {
        writeln!(
            list.output,
            "   Public RDAP skipped: no registry endpoint configured."
        )?;
    } else if domain.rdap_approval.is_none() {
        writeln!(
            list.output,
            "   Public RDAP awaits independently approved registration evidence."
        )?;
    } else {
        writeln!(
            list.output,
            "   Public RDAP configured with a local registration reference."
        )?;
    }
    list.evidence(Control::Rdap)?;
    writeln!(
        list.output,
        "   Account controls await operator verification."
    )?;
    list.guidance(
        "Review registration, expiry and locks against independent registrar records. Assign an owner for MFA, recovery and renewal.",
        "Check the registrar account for MFA for each administrator, a tested recovery path, applicable transfer and registry locks, auto-renewal, valid payment and expiry reminders.",
    )
}

fn write_optional(
    list: &mut Checklist<'_, impl Write>,
    config: Option<&Config>,
    domain: &Domain,
) -> io::Result<()> {
    list.step(
        "Review optional CT and edge coverage",
        "TLS and edge operators",
    )?;
    let ct = match (
        domain.ct,
        domain.ct_reference.is_some(),
        config.is_some_and(|config| config.interval(Check::Ct).is_some()),
    ) {
        (true, true, true) => "configured for serve with a reference",
        (true, false, true) => "configured for serve, awaiting an independent reference",
        _ => "disabled in the serve configuration for this domain",
    };
    let edge = if config.is_some_and(|config| config.edge_manifest.is_some()) {
        "manifest configured for serve, check that it covers this domain"
    } else {
        "no manifest configured"
    };
    writeln!(
        list.output,
        "   Skipped by this review — CT ({ct}), edge ({edge})."
    )?;
    list.guidance(
        "Decide scope and supply an independently collected CT inventory and independently approved edge manifest where needed.",
        "Check separate CT and edge results for coverage and compare against those references.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    use crate::report::Finding;
    use serde_json::json;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    fn config(
        directory: &tempfile::TempDir,
    ) -> std::result::Result<Config, Box<dyn std::error::Error>> {
        let path = directory.path().join("review.toml");
        std::fs::write(
            &path,
            r#"
database = "existing.sqlite"
ct_interval_seconds = 900
edge_interval_seconds = 900
edge_manifest = "manifest.json"

[[domains]]
name = "unknown.test"
rdap_base = "https://registry.test/"

[[domains]]
name = "sending.test"
ct = true
ct_reference = { file = "ct.json" }
security.sends_mail = true
security.dkim_selectors = ["mail"]

[[domains]]
name = "quiet.test"
security.sends_mail = false
security.approved_cas = []
"#,
        )?;
        Ok(Config::read(&path)?)
    }

    fn unknown_target() -> Target {
        let mut target = Target::new("security", Some("unknown.test".into()));
        target.error("rdap_approval_missing");
        target
    }

    #[test]
    fn hsts_review_distinguishes_policy_warnings_from_failed_checks() -> TestResult {
        let mut domain = Domain::for_review("example.test".into())?;
        let targets = [Target::new("security", Some(domain.name.clone()))];
        let report =
            serde_json::to_value(json_reports(std::slice::from_ref(&domain), None, &targets)?)?;
        assert!(report[0].get("hsts_scope").is_none());
        domain.security.hsts = true;
        domain.subdomains = ["www.example.test", "api.example.test"]
            .map(str::to_owned)
            .to_vec();
        let report =
            serde_json::to_value(json_reports(std::slice::from_ref(&domain), None, &targets)?)?;
        assert_eq!(report[0]["hsts_scope"], "apex_and_configured_subdomains");

        let observed = json!({
            "findings": [
                {"code": "hsts_short_max_age", "count": 1, "drift": false, "record_name": "example.test",
                 "details": [{"kind": "hsts", "owner": "example.test", "max_age_seconds": 300,
                              "header": "sentinel-key"}]},
                {"code": "hsts_subdomains_not_included", "count": 1, "drift": false, "record_name": "example.test"},
                {"code": "hsts_missing", "count": 1, "drift": true, "record_name": "www.example.test"},
                {"code": "hsts_unverified", "count": 1, "drift": false, "record_name": "api.example.test"},
            ],
            "coverage_errors": ["hsts_unverified"],
        });
        let mut output = Vec::new();
        write_domain(&mut output, None, &domain, &observed)?;
        let text = String::from_utf8(output)?;
        let section = text
            .split_once("Review HTTP Strict Transport Security")
            .ok_or("missing HSTS")?
            .1;
        assert!(section.contains("example.test and 2 configured subdomains"));
        assert!(section.contains("Warning — hsts_short_max_age (1) at example.test"));
        assert!(section.contains("example.test HSTS max-age=300 seconds"));
        assert!(section.contains("Informational — hsts_subdomains_not_included"));
        assert!(section.contains("High — hsts_missing (1) at www.example.test"));
        assert!(section.contains("Coverage — hsts_unverified (1) at api.example.test"));
        assert_eq!(text.matches("hsts_unverified").count(), 1);
        assert!(!text.contains("sentinel-key"));
        Ok(())
    }

    #[test]
    fn expiry_only_review_discloses_limits_without_printing_the_endpoint() -> TestResult {
        let mut domain = Domain::for_review("example.test".into())?;
        domain.security.registrar_expiry = Some(toml::from_str(
            "rdap_base='https://registrar.test/sentinel-secret/'\napproved='2030-01-01T00:00:00Z'",
        )?);
        let domains = [domain];
        let mut target = Target::new("security", Some("example.test".into()));
        target.error("rdap_registrar_expiry_unpublished");
        let targets = [target];
        let report = serde_json::to_value(json_reports(&domains, None, &targets)?)?;
        assert_eq!(report[0]["registration_scope"], "registrar_expiry_only");
        assert!(!report.to_string().contains("sentinel-secret"));
        let mut output = Vec::new();
        write(&mut output, &domains, None, &targets)?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("Full registration and lock checks are unavailable"));
        assert!(text.contains("Coverage — rdap_registrar_expiry_unpublished"));
        assert!(!text.contains("sentinel-secret"));
        assert!(!text.contains("Public RDAP skipped"));
        Ok(())
    }

    #[test]
    fn checklist_for_a_domain_argument_matches_a_minimal_config() -> TestResult {
        let directory = tempfile::tempdir()?;
        let config_argument = OsStr::new("minimal.toml");
        std::fs::write(
            directory.path().join(config_argument),
            "database = 'unused.sqlite'\n[[domains]]\nname = 'Unknown.Test.'\n",
        )?;
        let configured = crate::review_scope(config_argument, directory.path())?;
        let (domains, config) = configured.inputs();
        let targets = [unknown_target()];
        let mut expected = Vec::new();
        write(&mut expected, domains, config, &targets)?;

        let direct = crate::review_scope(OsStr::new("Unknown.Test."), directory.path())?;
        let (domains, config) = direct.inputs();
        let mut actual = Vec::new();
        write(&mut actual, domains, config, &targets)?;
        assert_eq!(String::from_utf8(actual)?, String::from_utf8(expected)?);
        Ok(())
    }

    #[test]
    fn checklist_keeps_roles_optional_coverage_and_snapshot_distinct() -> TestResult {
        let directory = tempfile::tempdir()?;
        let config = config(&directory)?;
        std::fs::write(&config.database, b"fixture must never be opened as SQLite")?;
        let quiet = Target::new("security", Some("quiet.test".into()));
        let mut sending = Target::new("security", Some("sending.test".into()));
        sending
            .findings
            .push(Finding::new("dkim_selector_invalid", 1, true));
        let mut output = Vec::new();
        write(
            &mut output,
            &config.domains,
            Some(&config),
            &[quiet, sending, unknown_target()],
        )?;
        let output = String::from_utf8(output)?;
        let (header, domains) = output
            .split_once("\nquiet.test\n")
            .ok_or("missing quiet.test")?;
        let (quiet, domains) = domains
            .split_once("\nsending.test\n")
            .ok_or("missing sending.test")?;
        let (sending, unknown) = domains
            .split_once("\nunknown.test\n")
            .ok_or("missing unknown.test")?;
        assert!(header.contains("One-time public drift snapshot"));
        assert!(quiet.contains("no confirmed findings reported"));
        assert!(quiet.contains("confirmed non-sending"));
        assert!(quiet.contains("DKIM message and selector checks are skipped"));
        assert!(quiet.contains("v=spf1 -all"));
        assert!(quiet.contains("full p=reject"));
        assert!(quiet.contains("Policy host mta-sts.quiet.test"));
        assert!(quiet.contains("RDAP skipped"));
        assert!(sending.contains("Finding — dkim_selector_invalid (1)"));
        assert!(sending.contains("mail._domainkey.sending.test"));
        assert!(sending.contains("CT (configured for serve with a reference)"));
        assert!(
            sending.contains("manifest configured for serve, check that it covers this domain")
        );
        assert!(unknown.contains("Role unknown"));
        assert!(unknown.contains("Hold policy promotion"));
        assert!(unknown.contains("Coverage is incomplete"));
        assert!(unknown.contains("Coverage — rdap_approval_missing"));
        assert!(unknown.contains("registrar account owner"));
        assert!(unknown.contains("MFA for each administrator, a tested recovery path"));
        assert_eq!(
            std::fs::read(config.database)?,
            b"fixture must never be opened as SQLite"
        );
        assert!(!directory.path().join("existing.sqlite-wal").exists());
        assert!(!directory.path().join("existing.sqlite-shm").exists());
        Ok(())
    }

    #[test]
    fn consumes_mixed_and_staged_evidence_without_echoing_report_addresses() -> TestResult {
        let directory = tempfile::tempdir()?;
        let config = config(&directory)?;
        let observed = json!({
            "findings": [
                {"code": "dkim_selector_invalid", "count": 1, "drift": true, "details": [{
                    "kind": "lookup", "record_type": "TXT", "outcome": "nxdomain",
                    "owner": "mail._domainkey.sending.test", "authority_zone": "provider.test",
                    "aliases": ["keys.provider.test"], "aliases_omitted": 2,
                    "terminal": "retired.provider.test", "raw_txt": "sentinel-key",
                }], "details_omitted": 3},
                {"code": "dmarc_rua_unauthorized", "count": 2, "drift": true, "details": [
                    {"kind": "mail", "owner": "_dmarc.sending.test", "address": "sentinel@report.test"},
                    {"kind": "lookup", "owner": "sending.test._report._dmarc.report.test"},
                ]},
                {"code": "caa_issuer_unapproved", "count": 1, "drift": true, "details": [{
                    "kind": "caa", "owner": "sending.test", "policy_owner": "test",
                    "property": {"tag": "issuewild", "issuer": "issuer.test", "param": "sentinel-ca"},
                }]},
                {"code": "dns_insufficient_sources", "count": 1, "drift": false, "details": [{
                    "kind": "lookup", "owner": "sending.test", "record_type": "SOA",
                    "sources": [{"server": "resolver.test", "outcome": "servfail"},
                                {"server": "https://resolver.test/?key=sentinel-http", "outcome": "answer"}],
                }]},
                {"code": "mta_sts_not_advertised", "count": 1, "drift": false},
            ],
            "coverage_errors": ["dns_insufficient_sources", "rdap_expiry_unpublished", "future_unclassified_code"],
            "dmarc_stage": {"target": "reject", "expires_on": "2028-02-29", "status": "active"},
        });
        let mut output = Vec::new();
        write_domain(&mut output, Some(&config), &config.domains[1], &observed)?;
        let output = String::from_utf8(output)?;
        let mut tail = output.as_str();
        for marker in [
            "Public scan — findings reported",
            "Coverage is incomplete",
            "Coverage — future_unclassified_code",
            "1. Confirm the outbound mail role",
            "2. Verify SPF and DKIM",
            "mail._domainkey.sending.test TXT (nxdomain), terminal retired.provider.test, authority zone provider.test",
            "Alias hop: keys.provider.test",
            "Alias hops omitted by scan limit: 2",
            "Evidence omitted by scan limit: 3",
            "3. Review DMARC enforcement",
            "Finding — dmarc_rua_unauthorized (2)",
            "_dmarc.sending.test TXT",
            "DMARC stage — active, target reject, expires 2028-02-29 UTC",
            "receipt and processing await independent proof",
            "approve policy promotion only after",
            "slowest sending cycle",
            "4. Verify DNSSEC",
            "Coverage — dns_insufficient_sources (1)",
            "resolver.test: servfail",
            "5. Review protective DNS reputation",
            "6. Confirm certificate issuers",
            "effective owner test, issuewild issuer.test",
            "primary and backup path",
            "7. Review HTTP Strict Transport Security",
            "HSTS check skipped",
            "8. Review inbound MTA-STS",
            "Informational — mta_sts_not_advertised (1)",
            "9. Verify registration and account controls",
            "Coverage — rdap_expiry_unpublished",
            "10. Review optional CT and edge coverage",
        ] {
            tail = tail
                .split_once(marker)
                .ok_or_else(|| format!("missing or out of order: {marker}"))?
                .1;
        }
        assert_eq!(output.matches("dns_insufficient_sources").count(), 1);
        assert!(!output.contains("sentinel"));
        assert!(!output.contains("report.test"));
        Ok(())
    }

    #[test]
    fn reports_each_dmarc_stage_with_its_follow_up() -> TestResult {
        for (status, action) in [
            ("active", "Track the deadline"),
            ("target_met", "Reject is published"),
            ("expired", "Escalate the expired quarantine approval"),
            ("unmet", "investigate the mismatch"),
            (
                "unverified",
                "Resolve policy or report authorization coverage",
            ),
        ] {
            let mut output = Vec::new();
            write_stage(
                &mut output,
                &json!({"status": status, "expires_on": "2028-02-29", "target": "reject"}),
            )?;
            let output = String::from_utf8(output)?;
            assert!(output.contains(status));
            assert!(output.contains(action));
        }
        let mut output = Vec::new();
        write_stage(&mut output, &Value::Null)?;
        assert!(output.is_empty());
        Ok(())
    }
}
