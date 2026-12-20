use std::fs;
use std::io::{Read, Write};
use std::mem::DropGuard;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn watcher() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_domainor"));
    command
        .env_remove("DOMAINOR_OTLP_METRICS_ENDPOINT")
        .env_remove("CERT_SPOTTER_TOKEN")
        .env_remove("EDGE_INTEGRITY_CF_READ_TOKEN");
    command
}

#[test]
fn offline_hash_and_bad_manifest_are_cli_contracts() -> Result<()> {
    let fixtures = tempfile::tempdir()?;
    let snapshot = fixtures.path().join("approved-tunnel.json");
    fs::write(&snapshot, br#"{"ingress":["a","b"],"enabled":true}"#)?;
    let output = watcher()
        .arg("edge-hash")
        .arg("tunnel_config")
        .arg(&snapshot)
        .output()?;
    assert!(output.status.success());
    assert_eq!(
        std::str::from_utf8(&output.stdout)?.trim(),
        "c571def5bf4306e92e3c3be51d70051dc7f1baf40cee722a81b67a7461b31e41"
    );

    let manifest = fixtures.path().join("edge.json");
    fs::write(
        &manifest,
        br#"{"pages":[{"url":"https://alice:sentinel-secret@page.test/","scripts":{}}]}"#,
    )?;
    let output = watcher().arg("edge").arg(&manifest).output()?;
    assert_eq!(output.status.code(), Some(2));
    let reports: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(reports[0]["kind"], "manifest");
    assert_eq!(reports[0]["coverage_errors"][0], "invalid_https_url");
    assert!(!std::str::from_utf8(&output.stdout)?.contains("sentinel-secret"));
    assert!(output.stderr.is_empty());
    Ok(())
}

#[test]
fn scheduled_edge_publishes_health_and_journals_coverage() -> Result<()> {
    let fixtures = tempfile::tempdir()?;
    let address = {
        let temporary = TcpListener::bind("127.0.0.1:0")?;
        temporary.local_addr()?
    };
    fs::write(fixtures.path().join("manifest.json"), b"malformed fixture")?;
    let config = fixtures.path().join("watcher.toml");
    fs::write(
        &config,
        format!(
            "database='state.sqlite'\nedge_interval_seconds=30\nedge_manifest='manifest.json'\n[health]\nkind='http'\nlisten='{address}'\n"
        ),
    )?;
    let log = fixtures.path().join("serve.log");
    let child = watcher()
        .arg("serve")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log)?)
        .spawn()?;
    let mut child = DropGuard::new(child, |mut child| {
        let _kill = child.kill();
        let _wait = child.wait();
    });
    wait_for_coverage(&mut child, address, "edge")?;
    let expected_log = "domainor check=edge baseline=not_applicable baselines_pending=0 baselines_unknown=0 coverage_errors=1 drift_findings=0 coverage_error=invalid_json";
    let log = fs::read_to_string(log)?;
    assert!(log.starts_with("domainor starting commit="));
    assert!(log.lines().any(|line| line == expected_log), "{log}");
    let output = watcher().arg("findings").arg(&config).output()?;
    assert!(output.status.success());
    let journal: Value = serde_json::from_slice(&output.stdout)?;
    let event = journal
        .as_array()
        .and_then(|events| events.iter().find(|event| event["check"] == "edge"))
        .ok_or("missing check event")?;
    assert_eq!(event["coverage_error"], true);
    assert_eq!(event["finding"]["code"], "invalid_json");
    Ok(())
}

#[test]
fn scheduled_provider_failures_have_distinct_private_target_attribution() -> Result<()> {
    let files = tempfile::tempdir()?;
    let config = files.path().join("config.toml");
    fs::write(
        &config,
        "database='state.sqlite'\nedge_interval_seconds=60\nedge_manifest='manifest.json'\n",
    )?;
    let entries = serde_json::json!({"cloudflare": [
        {"kind": "workers_routes", "zone_id": "1".repeat(32), "sha256": "0".repeat(64)},
        {"kind": "workers_routes", "zone_id": "2".repeat(32), "sha256": "0".repeat(64)},
        {"kind": "tunnel_config", "account_id": "a".repeat(32),
         "tunnel_id": "11111111-1111-1111-1111-111111111111", "sha256": "0".repeat(64)}
    ]});
    fs::write(
        files.path().join("manifest.json"),
        serde_json::to_vec(&entries)?,
    )?;
    let log = files.path().join("serve.log");
    let child = watcher()
        .arg("serve")
        .arg(&config)
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log)?)
        .spawn()?;
    let mut child = DropGuard::new(child, |mut child| {
        let _kill = child.kill();
        let _wait = child.wait();
    });
    let mut events = Vec::new();
    for _ in 0..50 {
        assert!(child.try_wait()?.is_none());
        let output = watcher().arg("findings").arg(&config).output()?;
        if output.status.success() {
            events = serde_json::from_slice::<Vec<Value>>(&output.stdout)?;
            if events.len() == 3 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(events.len(), 3);
    for (event, (position, kind)) in events.iter().zip([
        (2, "tunnel_config"),
        (1, "workers_routes"),
        (0, "workers_routes"),
    ]) {
        assert_eq!(
            event["target"],
            serde_json::json!({"kind": kind, "position": position})
        );
        assert_eq!(event["host"], "api.cloudflare.com");
        assert_eq!(event["finding"]["code"], "cloudflare_bearer_missing");
        assert_eq!(event["coverage_error"], true);
    }
    let db = rusqlite::Connection::open(files.path().join("state.sqlite"))?;
    let payloads = db
        .prepare("SELECT payload FROM events ORDER BY id")?
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    assert_ne!(payloads[0], payloads[1]);
    let output = format!(
        "{}{}",
        serde_json::to_string(&events)?,
        fs::read_to_string(log)?
    );
    for private in [
        "https://",
        "zone_id",
        "account_id",
        "tunnel_id",
        &"1".repeat(32),
        &"2".repeat(32),
        &"a".repeat(32),
    ] {
        assert!(!output.contains(private));
    }
    Ok(())
}

fn wait_for_coverage(child: &mut Child, address: SocketAddr, check: &str) -> Result<()> {
    for _ in 0..50 {
        if let Some(code) = child.try_wait()? {
            return Err(format!("serve exited early {code}").into());
        }
        if let Ok(response) = get_health(address) {
            assert!(response.starts_with("HTTP/1.1 503 Service Unavailable"));
            let (_, body) = response
                .split_once("\r\n\r\n")
                .ok_or("invalid HTTP response")?;
            let report: Value = serde_json::from_str(body)?;
            match report["checks"][check]["status"].as_str() {
                Some("coverage_lost") => {
                    assert_eq!(report["checks"][check]["coverage_errors"], 1);
                    assert!(report["checks"][check]["drift_revision"].is_null());
                    return Ok(());
                }
                Some("starting") => {}
                _ => return Err("unrecognized health state".into()),
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err("serve never published coverage loss".into())
}

fn get_health(address: SocketAddr) -> Result<String> {
    let timeout = Duration::from_millis(250);
    let mut socket = TcpStream::connect_timeout(&address, timeout)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    let mut response = String::new();
    socket.take(4096).read_to_string(&mut response)?;
    Ok(response)
}

#[test]
fn review_is_read_only_and_requires_domains() -> Result<()> {
    let files = tempfile::tempdir()?;
    let config = files.path().join("config.toml");
    fs::write(
        &config,
        "database='unused.sqlite'\nedge_interval_seconds=60\nedge_manifest='edges.json'\n",
    )?;
    for options in [&[][..], &["--checklist"]] {
        let output = watcher()
            .arg("review")
            .arg(&config)
            .args(options)
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stderr, b"review_domains_missing\n");
        assert!(output.stdout.is_empty());
    }
    assert!(!files.path().join("unused.sqlite").exists());
    let help = watcher().arg("--help").output()?;
    assert!(help.status.success());
    let usage = std::str::from_utf8(&help.stdout)?;
    assert!(
        usage.contains("domainor review CONFIG|DOMAIN [--checklist]")
            && usage.contains("domainor serve CONFIG")
    );
    let output = watcher()
        .arg("review")
        .arg(&config)
        .arg("--unknown")
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, help.stdout);
    Ok(())
}

#[test]
fn review_preserves_config_paths_and_rejects_extra_arguments() -> Result<()> {
    let files = tempfile::tempdir()?;
    fs::write(
        files.path().join("example.test"),
        "database='unused.sqlite'\nedge_interval_seconds=60\nedge_manifest='edges.json'\n",
    )?;
    for (path, error) in [
        ("example.test", &b"review_domains_missing\n"[..]),
        ("missing.toml", b"input_unreadable\n"),
        ("exa_mple.test", b"input_unreadable\n"),
    ] {
        let output = watcher()
            .current_dir(files.path())
            .args(["review", path])
            .output()?;
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stderr, error);
        assert!(output.stdout.is_empty());
    }
    let help = watcher().arg("--help").output()?;
    let output = watcher()
        .current_dir(files.path())
        .args(["review", "example.test", "--checklist", "extra"])
        .output()?;
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stderr, help.stdout);
    assert!(output.stdout.is_empty());
    assert!(!files.path().join("unused.sqlite").exists());
    Ok(())
}

#[test]
fn reads_legacy_state_and_upgrades_only_when_service_owns_the_database() -> Result<()> {
    let files = tempfile::tempdir()?;
    let config = files.path().join("config.toml");
    let database = files.path().join("state.sqlite");
    let reserved = TcpListener::bind("127.0.0.1:0")?;
    let address = reserved.local_addr()?;
    fs::write(
        &config,
        format!(
            "database='state.sqlite'\nedge_interval_seconds=60\nedge_manifest='edges.json'\n[health]\nkind='http'\nlisten='{address}'\n"
        ),
    )?;
    fs::write(files.path().join("edges.json"), b"malformed fixture")?;
    let pending = || watcher().arg("pending").arg(&config).output();
    let findings = || watcher().arg("findings").arg(&config).output();
    for missing in [pending()?, findings()?] {
        assert_eq!(missing.status.code(), Some(2));
        assert_eq!(missing.stderr, b"state_open\n");
        assert!(missing.stdout.is_empty());
    }
    assert!(!database.exists());

    let mut db = rusqlite::Connection::open(&database)?;
    db.execute_batch(
        "PRAGMA user_version = 1;
         CREATE TABLE snapshots(check_name TEXT, host TEXT, revision INTEGER, payload BLOB,
           PRIMARY KEY(check_name, host)) STRICT;
         CREATE TABLE drift(check_name TEXT PRIMARY KEY, revision INTEGER, acknowledged INTEGER) STRICT;
         CREATE TABLE events(id INTEGER PRIMARY KEY, payload BLOB CHECK(length(payload) <= 1024)) STRICT;",
    )?;
    let initialized = fs::read(&database)?;
    let output = pending()?;
    assert!(output.status.success());
    let cold: Value = serde_json::from_slice(&output.stdout)?;
    for (index, check) in ["dns", "ct", "security"].into_iter().enumerate() {
        assert_eq!(cold[index]["check"], check);
        assert_eq!(cold[index]["acknowledged_through"], 0);
        assert_eq!(cold[index]["latest_revision"], 0);
        assert!(cold[index]["pending_range"].is_null());
        assert_eq!(cold[index]["gaps"], serde_json::json!([]));
        assert_eq!(cold[index]["revisions"], serde_json::json!([]));
    }
    assert_eq!(fs::read(&database)?, initialized);

    db.execute_batch(
        "INSERT INTO snapshots VALUES ('dns','example.test',19,CAST('42' AS BLOB));
         INSERT INTO drift VALUES ('dns', 8, 6);",
    )?;
    let journal = br#"{"check":"dns","host":"example.test","at":1,"finding":{"code":"dns_cname_changed","count":1,"drift":true},"coverage_error":false,"drift_revision":8}"#;
    db.execute(
        "INSERT INTO events(id, payload) VALUES (2048, ?1)",
        [journal.as_slice()],
    )?;
    let before = fs::read(&database)?;
    let output = pending()?;
    assert!(output.status.success());
    assert_eq!(fs::read(&database)?, before);
    let legacy: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(legacy[0]["acknowledged_through"], 6);
    assert_eq!(legacy[0]["latest_revision"], 8);
    assert_eq!(
        legacy[0]["pending_range"],
        serde_json::json!({"first": 7, "last": 8})
    );
    assert_eq!(
        legacy[0]["gaps"],
        serde_json::json!([{"range": {"first": 7, "last": 8}, "reason": "legacy"}])
    );
    assert_eq!(legacy[0]["revisions"], serde_json::json!([]));

    let journal_before = findings()?;
    assert!(journal_before.status.success());
    let journal_before: Value = serde_json::from_slice(&journal_before.stdout)?;
    assert_eq!(
        journal_before,
        serde_json::json!([serde_json::from_slice::<Value>(journal)?])
    );

    let ownership = fs::File::create(files.path().join("state.sqlite.serve.lock"))?;
    ownership.try_lock()?;
    let ack = watcher()
        .arg("acknowledge")
        .arg(&config)
        .args(["dns", "8"])
        .output()?;
    assert_eq!(ack.status.code(), Some(2));
    assert_eq!(ack.stderr, b"state_upgrade_required\n");
    let blocked = watcher().arg("serve").arg(&config).output()?;
    assert_eq!(blocked.status.code(), Some(2));
    assert!(blocked.stderr.ends_with(b"state_already_served\n"));
    assert_eq!(fs::read(&database)?, before);
    drop(ownership);
    drop(reserved);

    let v2_service = || -> Result<_> {
        let child = watcher()
            .arg("serve")
            .arg(&config)
            .stdout(Stdio::null())
            .spawn()?;
        let mut child = DropGuard::new(child, |mut child| {
            let _kill = child.kill();
            let _wait = child.wait();
        });
        wait_for_coverage(&mut child, address, "edge")?;
        Ok(child)
    };
    let service = v2_service()?;
    assert_eq!(
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?,
        2
    );
    {
        // The deployed v1 poll writes its snapshot before the positional drift upsert.
        let stale = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        stale.execute("UPDATE snapshots SET revision = 20, payload = CAST('43' AS BLOB) WHERE check_name = 'dns'", [])?;
        let error = stale.query_row(
            "INSERT INTO drift VALUES (?1, 1, 0)
             ON CONFLICT(check_name) DO UPDATE SET revision = revision + 1
             RETURNING revision",
            ["dns"],
            |row| row.get::<_, i64>(0),
        );
        assert!(
            matches!(error, Err(rusqlite::Error::SqliteFailure(_, Some(message))) if message.contains("4 columns but 3 values"))
        );
    }
    assert_eq!(
        db.query_row(
            "SELECT revision FROM snapshots WHERE check_name = 'dns'",
            [],
            |row| row.get::<_, i64>(0)
        )?,
        19
    );
    assert_eq!(pending()?.stdout, output.stdout);
    drop(service);
    let _reopened = v2_service()?;
    assert_eq!(pending()?.stdout, output.stdout);
    let journal_after = findings()?;
    assert!(journal_after.status.success());
    let events: Vec<Value> = serde_json::from_slice(&journal_after.stdout)?;
    assert_eq!(events.last(), Some(&journal_before[0]));
    let ack = watcher()
        .arg("acknowledge")
        .arg(&config)
        .args(["dns", "8"])
        .output()?;
    assert!(ack.status.success());
    let acknowledged: Value = serde_json::from_slice(&pending()?.stdout)?;
    assert_eq!(acknowledged[0]["acknowledged_through"], 8);
    assert!(acknowledged[0]["pending_range"].is_null());
    Ok(())
}

#[test]
fn serve_sends_otlp_and_keeps_health_and_persistence_when_collector_stalls() -> Result<()> {
    use std::io::{BufRead, BufReader};
    use std::time::Instant;

    let fixtures = tempfile::tempdir()?;
    fs::write(
        fixtures.path().join("manifest.json"),
        b"broken local fixture",
    )?;
    let collector = TcpListener::bind("127.0.0.1:0")?;
    collector.set_nonblocking(true)?;
    let address = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let config = fixtures.path().join("watcher.toml");
    fs::write(
        &config,
        format!(
            "database='state.sqlite'\nedge_interval_seconds=30\nedge_manifest='manifest.json'\n[health]\nkind='http'\nlisten='{address}'\n"
        ),
    )?;
    let child = watcher()
        .arg("serve")
        .arg(&config)
        .env(
            "DOMAINOR_OTLP_METRICS_ENDPOINT",
            format!("http://{}/v1/metrics", collector.local_addr()?),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut child = DropGuard::new(child, |mut child| {
        let _kill = child.kill();
        let _wait = child.wait();
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let stream = loop {
        match collector.accept() {
            Ok((socket, _)) => break socket,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error.into()),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let _read = reader.read_line(&mut line)?;
    assert_eq!(line, "POST /v1/metrics HTTP/1.1\r\n");
    let mut length = None;
    let mut content_type_json = false;
    for _ in 0..30 {
        line.clear();
        let _read = reader.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        if let Some((header, value)) = line.split_once(':') {
            if header.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse::<usize>()?);
            } else if header.eq_ignore_ascii_case("content-type") {
                content_type_json = value.trim() == "application/json";
            }
        }
    }
    assert!(content_type_json);
    let length = length
        .filter(|length| *length <= 16 * 1024)
        .ok_or("invalid telemetry length")?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let export: Value = serde_json::from_slice(&body)?;
    let scope = &export["resourceMetrics"][0]["scopeMetrics"][0];
    assert_eq!(scope["scope"]["name"], "domainor");
    assert_eq!(scope["metrics"][0]["sum"]["aggregationTemporality"], 2);
    assert_eq!(
        scope["metrics"][0]["sum"]["dataPoints"][0]["attributes"][0]["value"]["stringValue"],
        "edge"
    );
    assert!(!String::from_utf8_lossy(&body).contains("invalid_json"));
    // The test reader deliberately never answers this request.
    wait_for_coverage(&mut child, address, "edge")?;
    let findings = watcher().arg("findings").arg(config).output()?;
    assert!(findings.status.success());
    assert!(String::from_utf8_lossy(&findings.stdout).contains("invalid_json"));
    Ok(())
}
