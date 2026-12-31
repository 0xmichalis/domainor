# Edge integrity

Save an operator-approved manifest as `edge-manifest.json`. Either array may be omitted. Include at least one target. An empty or omitted Cloudflare array requires no token.

```json
{
  "pages": [
    {
      "url": "https://example.com/",
      "scripts": {},
      "inline_sha256": []
    }
  ],
  "cloudflare": []
}
```

Map each approved absolute script URL to its lowercase SHA-256 of the raw response body. Each URL is expected once. Include one digest per approved inline script, including repeated digests. Omission means no inline scripts are approved. As in Content Security Policy, inline scripts include event handler attributes, whose names start with `on`, and attribute values that contain `javascript:` in any case, ignoring tabs and newlines. Inline hashes use the UTF-8 script text or attribute value after HTML5 parsing and line-ending normalization. The watcher includes HTML and SVG scripts and inline data scripts, including those in template contents, since declarative shadow roots run their scripts. It resolves relative sources using the base in effect when each script is encountered. A base inside a template has no effect. An unparseable first base reports `external_added` and sources use the page address. Every later non-template base with an href also reports `external_added`, while the first base keeps its URL effect. If an enforced response or non-template meta Content Security Policy contains `base-uri`, each source whose base resolution differs from or cannot resolve against the page address also reports `external_added`. Frames, objects, embeds, meta refreshes and `Refresh` or `Speculation-Rules` response headers are reported as `embedded_document` drift, since the watcher cannot check those documents. Script elements and attribute scripts share the per-page limit of 128. The watcher fetches only approved URLs present in the parsed page. Requests use anonymous HTTPS on port 443 without URL credentials or fragments. Redirects, unexpected encodings, non-200 responses, malformed HTML and incomplete or oversized bodies cause coverage errors. The accepted `Content-Type` is `text/html`, optionally followed by one `charset` parameter naming UTF-8, with balanced double quotes allowed around the label. Other parameters and whitespace inside a parameter cause coverage errors. Encoding must be pinned by that UTF-8 charset parameter or a leading UTF-8 byte order mark. Pages served as `text/html` without either report `page_charset`; configure the server to send `Content-Type: text/html; charset=utf-8`. Within a select, only HTML `option`, `optgroup`, `hr`, `script` and `template` elements are accepted; template contents start a new scope. Other select content, including customizable-select `button` and `selectedcontent` markup, causes `page_malformed_html` because browser inventories can differ. The tree is limited during parsing and the final walk to 24,000 nodes, including text and template fragments, and depth 128. A missing doctype is recoverable. Outbound HTTPS and authoritative DNS probes reject non-public destinations.

Parsing has a two-second per-page allowance. An element may retain at most 64 attributes. Parsing may retain at most 262,144 attribute instances across the document, including formatting reconstruction and merged attributes: half the 512 KiB body limit, since every source attribute needs at least a separator and a name byte. Only parser copies can exceed the document attribute budget. Exceeding either attribute budget reports `page_tree_limit`. Markup tokens, including tags, comments and doctypes, and deferred table text that require more than 8 KiB of input between tree-progress checkpoints also report `page_tree_limit`; large script and style text is streamed. Node creation counts include nodes later detached and reconstructed formatting copies, and temporary depth also counts. These limits can reject pages whose final tree is smaller than the creation budgets.

Cloudflare entries contain `kind = "workers_routes"`, `zone_id` and `sha256`, or `kind = "tunnel_config"`, `account_id`, `tunnel_id` and `sha256`. Set `EDGE_INTEGRITY_CF_READ_TOKEN` with Workers Routes Read or Cloudflare Tunnel Read on the monitored resources. The bearer is scoped to the fixed Cloudflare API host. Hash either a saved full API response or the approved route array or tunnel config object offline. Routes hash sorted identities containing pattern, script, service, environment and request-limit fail-open. Missing optional fields hash as null. Tunnels hash `result.config` with canonical object keys and original array order. The watcher rejects evidence of partial pagination, duplicate keys and nesting beyond 32 levels. Integers must be within ±9,007,199,254,740,991. Fractional values must round-trip through IEEE-754.

Generate page digests from reviewed build artifacts and Cloudflare digests from independently approved desired configuration. Keep the manifest outside the provider’s write access. The watcher never refreshes it from a live response. A tunnel match verifies that the configuration object returned by the API hashes to the approved value. A routes match covers the listed route identity fields. Either API can conceal what the provider actually runs. The page check separately verifies the inventory and asset bytes served to this watcher. An edge can serve different bytes to other clients.

```sh
./target/release/domainor edge-hash workers_routes workers-routes.json
```

```sh
./target/release/domainor edge-hash tunnel_config tunnel-config.json
```

```sh
./target/release/domainor edge edge-manifest.json
```

The one-shot command prints a JSON array with each target's kind, host, findings and coverage errors. Exit 0 means clean, 1 means confirmed drift even with coverage errors, and 2 means incomplete coverage without confirmed drift. Enable the edge interval and manifest path to run the same check on a schedule.

## Inline scripts with a response nonce

Exact inline hashes remain the default. A page may replace **one** entry in `inline_sha256` with an `inline_nonce` object alongside that array. The object counts as one script. Keep the raw digests of every other inline script, including duplicates. Older watchers reject the new field.

Prepare these four required fields offline from independently reviewed release artifacts and the intended response policy. Never derive an approval from a served page alone.

| Field | Approved value |
| --- | --- |
| `position` | One-based position among inline HTML script elements in tree order, excluding templates, SVG, attributes and external scripts. The selected element must have exactly one attribute, `nonce`. |
| `offsets` | Increasing list of 1–128 zero-based UTF-8 byte offsets into the parsed script text. Point to the first byte of every nonce value in compact escaped JSON fields such as `{\"nonce\":\"…\"}`. The opening quote of the key must follow `{` or `,` and the closing quote of the value must precede `,` or `}`. |
| `script_sha256` | Lowercase SHA-256 of that script text with the 24 bytes at each listed offset replaced by 24 zero bytes (NUL). Keep the delimiters, release identifiers, paths and every other byte unchanged. |
| `policy_sha256` | Lowercase SHA-256 of the entire enforced header value as received by the HTTP client, excluding the header name. Replace only the 24 value bytes of the quoted `script-src` nonce source with 24 NUL bytes. Preserve all remaining bytes, including whitespace and any `nonce-` text in URLs. |

The watcher accepts one ASCII `Content-Security-Policy` header of at most 8 KiB, with unique lowercase directive names and exactly one `'nonce-…'` source across the policy. That source must appear in `script-src`. Other supported script sources are `'self'`, `'strict-dynamic'`, `'wasm-unsafe-eval'` and HTTPS hostnames without wildcards, ports or paths. Multiple policies, a non-template CSP meta element and `script-src-elem` disallow a match. Report-only headers cannot supply the nonce.

The source must encode 16 bytes in canonical padded standard Base64. The selected attribute, every other present nonce attribute and every declared field must match the source exactly. The check cannot establish freshness or randomness. On mismatch the script retains its raw hash and the nonce approval is reported as `inline_missing`. Extra scripts and asset checks still count. Changes to stream boundaries, policy formatting or release bytes require fresh review. Check repeated independent renders and a deliberate one-byte change offline before enabling the approval.

## Browser conformance tests

The bounded [fixture corpus](../tests/fixtures/edge-browser.json) is shared by the Rust scanner tests and a [Playwright runner](../tests/edge-browser/check.mjs). Each tested browser loads an inert document and empty scripts from a loopback-only server; the runner aborts requests to any other origin. It checks final base URL, parsed script source declarations (including inert templates), inline text and the actual requests the fixture server receives. It does not evaluate arbitrary site code. The production binary and image do not require a browser.

Local baseline: Chromium 143.0.7499.0, Firefox 146.0.1 and WebKit 26.0, all on Linux. All three kept the first document base, ignored a template base and did not request the template's script. They accepted the malformed-markup fixture and both meta-only and conflicting charset fixtures. Domainor intentionally reports incomplete coverage on those cases instead of relying on browser error recovery or encoding sniffing. The corpus also checks a UTF-8 BOM, active script content inside a select, and a 250 KB page. Exact byte and script-count limits, their first overflow, and the next healthy check are asserted over the scanner's HTTPS fixture. Lower-level Rust tests cover tree, attribute and depth limits.

These checks are a regression baseline, not a browser-equivalence guarantee. Final DOM URLs may differ from earlier load-time URLs if a base is encountered late or mutated; the watcher does not execute code, observe runtime script insertion or model speculative fetches. Browser-specific select markup and unpinned encodings remain unsupported. The monitored response is not a guarantee of what authenticated users or different clients receive.

```sh
cd tests/edge-browser
npm ci --ignore-scripts --no-audit --no-fund
npx --no-install playwright install --with-deps chromium firefox webkit
node check.mjs
```

The runner prints the exact browser versions on every run. On a non-CI system with dependencies already installed, omit `--with-deps`. Browser binaries are only installed for this test.
