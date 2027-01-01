# Domainor

Review and monitor your domains’ public security configuration. Domainor checks DNS, DNSSEC, registration and email authentication. Optional checks cover [HTTP Strict Transport Security (HSTS)](docs/domain-security.md#optional-hsts-monitoring), protective DNS reputation, certificate transparency, page scripts and Cloudflare configuration.

Build from the repository root and set up the domains and their independent evidence sources. [Configuration](docs/operations.md) · [First domain review](docs/domain-security.md#run-your-first-review) · [Evidence](docs/verification.md) · [Edge integrity](docs/edge.md)

```sh
cargo build --release --locked
```

Run one domain review with a checklist for the people responsible for each control.

```sh
./target/release/domainor review config.toml --checklist
```

Review a single domain with default settings and no config file.

```sh
./target/release/domainor review example.com --checklist
```

Omit the flag for machine-readable JSON.

```sh
./target/release/domainor review config.toml
```

Continuously monitor the configured domains and store findings in SQLite. To track a subdomain's addresses or CNAME, list the hostname under its registered zone. [Subdomain configuration](docs/operations.md#monitoring-subdomains)

The `review` and `findings` JSON outputs can include bounded finding `details`. DNS changes show affected owners and record types, changed values where safe, and authoritative TTLs in seconds. DNSKEY fingerprints are SHA-256 hashes of the canonical record text. Failed DKIM lookups show the selector, terminal alias target and available authority or resolver evidence. Mail TXT changes identify the affected owner. Generic TXT values, mailboxes, signing keys and CAA parameters stay private.

The optional loopback `GET /healthz` returns 200 when the enabled checks are fresh, corroborated and clean, or 503 during startup, drift or loss of coverage.

```sh
./target/release/domainor serve config.toml
```

The signed, nonroot distroless image starts in service mode. [Run the container](docs/operations.md#container)

[Security policy](SECURITY.md)

Domainor is available under [MITNC-1.0](LICENSE). Third-party code and notices remain under their original terms.
