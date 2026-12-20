mod config;
mod ct;
mod dns;
mod edge;
mod http;
mod input;
mod net;
mod persistence;
mod poll_clock;
mod provenance;
mod report;
mod review;
mod scheduling;
mod service;
mod state;
mod strict_json;
mod telemetry;
#[cfg(test)]
mod test_http;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use tokio::time::Instant;

use crate::config::{Check, Config, Domain};
use crate::input::Result;
use crate::state::Store;

const USAGE: &str = "domainor review CONFIG|DOMAIN [--checklist]\n\
    domainor serve CONFIG\n\
    domainor edge MANIFEST\n\
    domainor edge-hash workers_routes|tunnel_config SNAPSHOT\n\
    domainor findings CONFIG\n\
    domainor pending CONFIG\n\
    domainor acknowledge CONFIG dns|ct|security REVISION";

#[tokio::main(worker_threads = 2)]
async fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).take(5).collect();
    match run(&arguments).await {
        Ok(code) => ExitCode::from(code),
        Err(code) => {
            let _stderr = writeln!(io::stderr().lock(), "{code}");
            ExitCode::from(2)
        }
    }
}

async fn run(arguments: &[OsString]) -> Result<u8> {
    let command = arguments.first().and_then(|value| value.to_str());
    match (command, arguments) {
        (Some("review"), [_, argument, options @ ..])
            if options.is_empty() || matches!(options, [flag] if flag == "--checklist") =>
        {
            let scope = review_scope(argument, Path::new(""))?;
            let (domains, config) = scope.inputs();
            if domains.is_empty() {
                return Err("review_domains_missing");
            }
            let targets = dns::security::review(&http::client()?, domains).await;
            if options.is_empty() {
                write_json(&review::json_reports(domains, config, &targets)?)?;
            } else {
                review::write(&mut io::stdout().lock(), domains, config, &targets)?;
            }
            return Ok(report::exit_status(&targets));
        }
        (Some("serve"), [_, path]) => {
            let commit = option_env!("GIT_COMMIT")
                .filter(|value| {
                    (7..=64).contains(&value.len())
                        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
                .unwrap_or("unknown");
            let _stderr = writeln!(io::stderr().lock(), "domainor starting commit={commit}");
            service::serve(Config::read(Path::new(path))?).await?;
        }
        (Some("edge"), [_, path]) => {
            let reports = match http::client() {
                Ok(client) => {
                    edge::run(&client, Path::new(path), Instant::now() + edge::BUDGET).await
                }
                Err(code) => {
                    let mut target = report::Target::new("manifest", None);
                    target.error(code);
                    vec![target]
                }
            };
            let exit = report::exit_status(&reports);
            write_json(&reports)?;
            return Ok(exit);
        }
        (Some("edge-hash"), [_, kind, path]) => {
            let hash = edge::offline_digest(
                kind.to_str().ok_or("invalid_snapshot_kind")?,
                Path::new(path),
            )?;
            writeln!(io::stdout().lock(), "{hash}").map_err(|_| "output_write")?;
        }
        (Some("findings"), [_, path]) => {
            let config = Config::read(Path::new(path))?;
            write_json(&Store::findings(&config.database)?)?;
        }
        (Some("pending"), [_, path]) => {
            let config = Config::read(Path::new(path))?;
            write_json(&Store::pending(&config.database)?)?;
        }
        (Some("acknowledge"), [_, path, check, revision]) => {
            let check = match check.to_str() {
                Some("dns") => Check::Dns,
                Some("ct") => Check::Ct,
                Some("security") => Check::Security,
                _ => return Err("invalid_acknowledge_check"),
            };
            let revision = revision
                .to_str()
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|revision| *revision > 0)
                .ok_or("invalid_drift_revision")?;
            let config = Config::read(Path::new(path))?;
            Store::open_for_acknowledgment(&config.database)?.acknowledge(check, revision)?;
        }
        (Some("--help" | "-h"), [_]) => {
            writeln!(io::stdout().lock(), "{USAGE}").map_err(|_| "output_write")?;
        }
        _ => return Err(USAGE),
    }
    Ok(0)
}

enum ReviewScope {
    Domain(Domain),
    Config(Config),
}

impl ReviewScope {
    fn inputs(&self) -> (&[Domain], Option<&Config>) {
        match self {
            Self::Domain(domain) => (std::slice::from_ref(domain), None),
            Self::Config(config) => (&config.domains, Some(config)),
        }
    }
}

fn review_scope(argument: &OsStr, directory: &Path) -> Result<ReviewScope> {
    if let Some(name) = review_domain(argument, directory) {
        Domain::for_review(name).map(ReviewScope::Domain)
    } else {
        Config::read(&directory.join(argument)).map(ReviewScope::Config)
    }
}

fn review_domain(argument: &OsStr, directory: &Path) -> Option<String> {
    let raw = argument.to_str()?;
    let name = config::dns_name(raw, false).ok()?;
    if !name.contains('.')
        || raw
            .rsplit_once('.')
            .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("toml"))
    {
        return None;
    }
    // A dangling symlink still reserves its name as a config path.
    match fs::symlink_metadata(directory.join(raw)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Some(name),
        _ => None,
    }
}

fn write_json(value: &impl Serialize) -> Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value).map_err(|_| "output_write")?;
    writeln!(output).map_err(|_| "output_write")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_scope_prefers_an_existing_config_to_a_domain()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let argument = OsStr::new("Example.Test.");
        let scope = review_scope(argument, directory.path())?;
        let (domains, config) = scope.inputs();
        assert!(config.is_none());
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].name, "example.test");
        assert_eq!(domains[0].security.sends_mail, None);

        fs::write(
            directory.path().join(argument),
            "database = 'unused.sqlite'\n[[domains]]\nname = 'configured.test'\nsecurity.sends_mail = false\n",
        )?;
        let scope = review_scope(argument, directory.path())?;
        let (domains, config) = scope.inputs();
        let config = config.ok_or("missing review config")?;
        assert_eq!(config.database, directory.path().join("unused.sqlite"));
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].name, "configured.test");
        assert_eq!(domains[0].security.sends_mail, Some(false));
        Ok(())
    }

    #[test]
    fn selects_review_domain_only_for_unambiguous_names() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let long_name = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "b".repeat(62));
        let max_name = &long_name[..253];
        for (argument, expected) in [
            ("example.com", Some("example.com")),
            ("Example.COM.", Some("example.com")),
            ("sub.example.co.uk", Some("sub.example.co.uk")),
            ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
            (max_name, Some(max_name)),
            ("config.toml", None),
            ("CONFIG.TOML", None),
            ("example.toml", None),
            ("example.toml.", Some("example.toml")),
            ("./example.com", None),
            ("dir/example.com", None),
            ("/example.com", None),
            ("localhost", None),
            ("com.", None),
            ("exa_mple.com", None),
            ("-a.example.com", None),
            ("a..example.com", None),
            ("", None),
            ("bücher.example", None),
            (&long_name, None),
        ] {
            assert_eq!(
                review_domain(OsStr::new(argument), directory.path()).as_deref(),
                expected,
                "{argument}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn review_treats_dangling_symlinks_and_metadata_errors_as_config_paths() -> io::Result<()> {
        let directory = tempfile::tempdir()?;
        let argument = OsStr::new("example.test");
        std::os::unix::fs::symlink("missing", directory.path().join(argument))?;
        assert!(review_domain(argument, directory.path()).is_none());
        assert_eq!(
            review_domain(OsStr::new("example.test."), directory.path()).as_deref(),
            Some("example.test")
        );

        let loop_path = directory.path().join("loop");
        std::os::unix::fs::symlink("loop", &loop_path)?;
        assert!(review_domain(argument, &loop_path).is_none());
        Ok(())
    }
}
