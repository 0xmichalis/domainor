# Public domain review

`domainor review config.toml` checks each configured domain once, prints a JSON array ordered by domain and exits. Exit 0 means no confirmed finding or coverage error, 1 means at least one confirmed finding and 2 means incomplete coverage without a confirmed finding. Informational observations appear with `drift: false`. The command leaves SQLite untouched. In service mode the same review publishes under `security` and journals findings by domain. Each poll compares digests for mail TXT owners it could read. It replaces the baseline only after SPF, DMARC, MTA-STS and all configured DKIM selector TXT lookups succeed. A detected mail-record change is reported again on each poll while it remains visible and another mail TXT lookup for the domain keeps failing. Changes stay pending until the operator acknowledges the observed revision.

The review covers the publicly observable domain controls in the [SEAL DNS Registrar checklist, revision 1.1](https://frameworks.securityalliance.org/certs/sfc-dns-registrar/). A healthy result attests only to the published configuration and the local approvals described below. Registrar account access, message signing and alignment, report processing and organizational controls require separate evidence.

## Run your first review

From the repository root, build domainor.

```sh
cargo build --release --locked
```

Run `./target/release/domainor review example.com --checklist` for a single domain with default settings and no config file or database. The argument selects this form when it passes config domain name validation and contains a dot after normalization, has no `.toml` suffix (case-insensitive), and has no corresponding filesystem entry. Otherwise domainor treats it as a config path, including when it cannot check for the entry.

Settings such as DKIM selectors, mail role, approved CAs, registry lock requirements and the DMARC stage date are available only in a config file.

Save this minimal configuration as `config.toml` and replace `example.test` with the zone apex you manage. Repeat `[[domains]]` for each additional zone. Leave the mail role unset until its owner confirms it. The `database` path is required by the shared configuration and remains untouched by review.

```toml
database = "domainor.sqlite"

[[domains]]
name = "example.test"
```

```sh
./target/release/domainor review config.toml --checklist
```

Assign the checklist steps to the people who operate each control. Use the first run as a public drift snapshot. Record independent evidence, ownership and any open work separately. Exit 0 means the scan reported no confirmed finding or coverage error. Review skipped checks and operator actions even when it exits 0. Exit 1 still takes precedence when findings and coverage errors coexist. A `serve` poll can save a mail comparison baseline when every monitored mail TXT lookup succeeds. Baseline capture and acknowledgement track observed state. Compliance requires separate approval.

1. Reconcile actual mail sources and their owners against service configuration and sending logs over the slowest sending cycle. Check SaaS, transactional jobs, infrequent campaigns and sending subdomains. Set `sends_mail = true` or `false` after the owner confirms the role. Published SPF can guide the scan when the role is unknown. Hold policy promotion while the role is unresolved.
2. For a sending domain, get the selectors from the sending systems and verify received message headers from every source. Check the SPF-authenticated MAIL FROM and the DKIM signing domain against the From domain. Check DMARC pass, investigate failures, and confirm aggregate report receipt and processing through the slowest sending cycle before promoting policy. A published report address or DNS authorization does not establish delivery. When the review exposes a temporary stage, track its UTC deadline with the mail owner. For confirmed non-sending domains, verify that no legitimate senders remain before using deny-all SPF and full DMARC reject. [DMARC](https://www.rfc-editor.org/rfc/rfc9989.html) · [Aggregate reporting](https://www.rfc-editor.org/rfc/rfc9990.html)
3. Check CAA against issuance and renewal evidence for the actual primary and backup issuers, including managed services. Check effective CAA at each certificate name before tightening the policy. The registrar owner should verify MFA, recovery, locks, renewal and expiry reminders in the account. RDAP can corroborate public registration when configured. CT and edge coverage require separate checks. [CAA](https://www.rfc-editor.org/rfc/rfc8659.html) · [Evidence sources](verification.md) · [Edge coverage](edge.md)

After the owners review their evidence, update the local configuration and rerun the checklist. Use the same command without `--checklist` for JSON. Review performs one public security scan in either mode and makes no DNS, mail, registrar or SQLite changes.

## Public signals

| Signal | What domainor checks |
| --- | --- |
| Protective DNS (optional) | Query Quad9's threat-blocking resolver for the apex and configured subdomains. A provider policy block is a finding; an ambiguous or unavailable answer is lost coverage. |
| [HSTS](#optional-hsts-monitoring) (optional) | Check the first HTTPS response from each configured host for a valid, active Strict-Transport-Security header. |
| DNSSEC | Two validating recursive resolvers agree that the apex SOA is authenticated. An initially unsigned domain produces a finding on the first review. |
| CAA | Effective CAA includes an `issue` restriction. Every named issuer in `issue` or `issuewild` must appear in the locally approved list. An explicit denial permits no issuance for that property. Unknown issuer approval means incomplete coverage. |
| Registration | The public registry agrees with the local RDAP reference on the registration. A transfer prohibition must be published. Where registry lock is expected, all three server prohibitions must be present for transfer, update and delete. Expiry warnings start at 90 days. [RDAP approval](verification.md#registration-evidence) |
| Registrar expiry only | If the registry omits expiry, compare the registrar's deadline with a reviewed date. Verify registration and locks manually. [Expiry evidence](verification.md#registrar-expiry-only) |
| SPF | A single SPF policy describes allowed senders or denies all sending. Non-sending domains must publish `v=spf1 -all`. The check reads top-level syntax, including mechanism arguments, modifier names and at most one `redirect` and one `exp`. It rejects CIDR lengths with signs or leading zeroes, lengths above 32 for IPv4 or 128 for IPv6, and pass-qualified zero prefixes on `ip4`, `ip6`, `a` and `mx`. Evaluating individual senders and SPF dependencies requires a message context. |
| DMARC | The domain must publish one `_dmarc` policy starting with `v=DMARC1` with `p=reject`, full enforcement and testing disabled. Sending domains need an aggregate reporting mailbox in `rua`. An explicit per-domain approval can temporarily accept fully enforced `p=quarantine` with reporting. Subdomain policies must be at least as strict as the accepted `p`. |
| DKIM | At each configured selector, follow CNAMEs and require a single usable public key for email with SHA-256, except for a confirmed inactive Proton rotation selector. Require tabs or printable ASCII bytes throughout the key record. Check RSA key size or Ed25519 key length, revocation and testing flags. Sending domains without a known selector report incomplete coverage. |
| MTA-STS | For a published or expected policy, require one ASCII discovery record starting with `v=STSv1` and an `id=` field of 1 to 32 ASCII letters or digits. Fetch the fixed HTTPS policy, verify its approved SHA-256, require enforce mode and match the published MX hosts. An MX domain with no advertisement gets an informational finding. A configured digest makes a missing advertisement a confirmed finding. |

Each TXT record counts separately for these single-record checks, even when its joined text matches another record.

For [Proton's three-selector rotation](https://proton.me/support/anti-spoofing-custom-domain), configure `dkim_selectors = ["protonmail", "protonmail2", "protonmail3"]`. Domainor reports `dkim_selector_inactive` as informational only when a direct CNAME has a corroborated TXT absence under `domains.proton.ch` and another selector in the same Proton group has a usable key. A missing or misdirected CNAME, no usable sibling, invalid or revoked key, and a DNS lookup failure are not treated as normal rotation. Record-change baselines are unchanged. This check doesn't verify which key signed an actual message.

DMARC and MTA-STS count version tags with different case or extra whitespace as candidates. The single candidate must start with the exact version tag, followed by the end of the record or a semicolon with optional spaces or tabs before it.

DMARC tag names must be lowercase, including in policies found by the DNS Tree Walk. The `psd` tag accepts `y`, `n` or `u`.

Add settings after their `[[domains]]` entry. Repeat the table for each domain with its own values.

```toml
[domains.security]
sends_mail = true
dkim_selectors = ["mail"]
approved_cas = ["letsencrypt.org"]
registry_lock_required = true
```

With `sends_mail` omitted, domainor uses the published SPF profile to choose the sending checks. Set it explicitly to detect an unexpected change of role. Selectors are relative to `_domainkey` and come from your signing configuration or message headers. Supply up to eight. An empty `approved_cas` list permits only explicit denial. For MTA-STS, set `mta_sts_sha256` to the lowercase SHA-256 of the independently approved policy file’s exact bytes. A matching digest verifies what the HTTPS endpoint served from this network.

## Optional HSTS monitoring

Set `hsts = true` under `[domains.security]` when the apex and every host in
`subdomains` should serve HTTPS. Use DNS hostnames without underscores.
IP addresses are rejected. This check is off by default. Both
`review` and the scheduled security poll send an HTTPS `GET /` to each host.
Domainor reads the initial response, including redirects and error pages,
without following redirects. A policy at the destination cannot mask a
missing header on the original host.

JSON reviews include `hsts_scope: "apex_and_configured_subdomains"` when
enabled. Each finding identifies the host in `record_name`. Domainor reports
the observed lifetime in seconds for warnings and informational findings and omits
raw header values.

| Checklist result | Meaning |
| --- | --- |
| High | `hsts_missing`, `hsts_invalid` (including duplicate headers) and `hsts_disabled` (`max-age=0`) count as drift. Supply one valid header with a positive lifetime. |
| Warning | `hsts_short_max_age` means the lifetime is positive but below 31,536,000 seconds (one year). Increase it in stages as you verify HTTPS availability. |
| Informational | `hsts_subdomains_not_included` means the apex policy omits `includeSubDomains`. Verify HTTPS support for every affected subdomain before enabling inheritance. |
| Coverage | `hsts_unverified` means the HTTPS request failed (including DNS, TLS or deadline failures) or the header value exceeded 4,096 bytes. |

Warnings and informational findings alone leave the exit status and health
unchanged. Domainor checks each host independently of inherited policies and
browser preload lists. [HSTS specification](https://www.rfc-editor.org/rfc/rfc6797#section-6.1)
· [Rollout guidance](https://hstspreload.org/)

## Optional protective DNS reputation

Set `quad9_reputation = true` under `[domains.security]` to check the apex and
up to 16 already configured `subdomains` during `review` and each `security` poll.
It is off by default.

```toml
[domains.security]
quad9_reputation = true
```

Domainor sends only these configured names in A queries to
Quad9's threat-blocking DoH endpoint, independent of the authoritative and
unfiltered recursive DNS checks. No subscription or API key is required.
Domainor follows up to 12 CNAMEs within each reply without querying alias
targets separately. Without a block marker, the reply must include an address
or negative evidence for the final target to count as verified.

- `quad9_policy_blocked` means Quad9 returned an explicit policy block. The
  finding names the queried host and reports the provider marker: EDE 15, 16 or
  17, or Quad9's documented legacy NXDOMAIN with recursion unavailable and no
  answer or authority records. It does not prove that the name is malicious or
  that the domain was compromised; a CNAME destination may be blocked.
- `quad9_reputation_unverified` means the provider could not be queried reliably
  or the result was ambiguous. Ordinary NXDOMAIN with negative DNS proof is not
  a policy block; an unmarked SERVFAIL is not a block either. Raw EDE text is not
  saved. An unblocked answer does not prove that the domain is safe or that
  another protective resolver permits it.

Findings and coverage errors appear in the existing security journal, exit
status and health/telemetry outcomes. They do not update DNS or mail baselines,
change resolver settings, or join the unfiltered quorum. Compare a reported
block against independent evidence before remediation. This is a provider-view
check, not endpoint protection or a general threat-intelligence feed.
[Quad9's response markers](https://quad9.net/news/blog/were-updating-our-privacy-policy/)
· [Quad9 DNS services](https://docs.quad9.net/services/)

## Temporary DMARC quarantine

To approve a quarantine stage, add `dmarc_quarantine_until = "2028-02-29"` to that domain's `[domains.security]` table, using the approved expiry date. The stage expires at the start of that date (00:00 UTC). Older configurations continue to require reject. A one-shot review uses its start time. The service uses the start time of each domain poll, including after a restart. Full enforcement requires `t=n` or no `t` tag and `pct=100` or no `pct` tag.

The subdomain policy `sp` defaults to `p`. The policy for nonexistent subdomains `np` defaults to the effective `sp`. Each must be at least as strict as the accepted `p`, from `none` through `quarantine` to `reject`. A weaker policy produces `dmarc_subdomain_policy_weak` and leaves the stage `unmet`.

When configured, `domainor review` adds `dmarc_stage` with `target` (`reject`), `expires_on` (`YYYY-MM-DD`) and `status`.

| Status | Meaning |
| --- | --- |
| `active` | Resolver quorum observed fully enforced quarantine with verified aggregate reporting before expiry and at least quarantine for subdomains. |
| `target_met` | Resolver quorum observed fully enforced reject for the domain and its subdomains. Reporting and other findings are evaluated separately. |
| `expired` | Fully enforced quarantine remains published on or after the expiry date. |
| `unmet` | A confirmed policy fails the active stage or enforcement target. |
| `unverified` | DNS coverage is incomplete for the DMARC policy or reporting authorization. |

The service evaluates these conditions for current health and records confirmed violations and coverage errors. TXT changes still produce the independent `mail_records_changed` finding, including a transition to reject before the expiry date.

## External aggregate report authorization

The review checks `rua` on the configured domain's explicit DMARC policy. It supports single-mailbox `mailto:` URIs with an ASCII local part and no header parameters. It checks URI escaping before decoding the mailbox once, validates the mailbox syntax and deduplicates the DNS hosts. It compares organizational domains using the DNS Tree Walk, including `psd` records, and checks each external host's TXT authorization at `<policy-domain>._report._dmarc.<destination-host>`. The recursive answer accounts for DNS wildcard synthesis and exact-owner precedence. Authorization records can override the mailbox within the same destination host. [RFC 6068 §2](https://www.rfc-editor.org/rfc/rfc6068.html#section-2) · [RFC 9989 §4.10](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10) · [RFC 9990 §4](https://www.rfc-editor.org/rfc/rfc9990.html#section-4)

`dmarc_rua_unauthorized` counts external hosts without usable authorization. Unavailable or uncorroborated DNS answers produce `dmarc_rua_authorization_unverified` instead. More than eight distinct report hosts produces `dmarc_rua_destination_limit` without checking a subset. Resolver lookups share the domain deadline. Authorization coverage is evaluated independently of changes to the monitored TXT records.

The tree walk uses a parent policy with an invalid or missing `p`, or invalid `sp` or `np`, only when its `rua` meets the reporting URI syntax needed for the RFC's `p=none` fallback. The configured domain still needs a fully enforced policy and supported reporting to qualify for the quarantine stage. [RFC 9989 §4.10.1](https://www.rfc-editor.org/rfc/rfc9989.html#section-4.10.1)

The check makes DNS queries only. The JSON output and service journal omit report addresses, destination hosts and override values.

The protocol rules come from the public specifications. [SPF](https://www.rfc-editor.org/rfc/rfc7208) · [DKIM](https://www.rfc-editor.org/rfc/rfc6376) · [DKIM key requirements](https://www.rfc-editor.org/rfc/rfc8301) · [DMARC](https://www.rfc-editor.org/rfc/rfc9989) · [MTA-STS](https://www.rfc-editor.org/rfc/rfc8461)
