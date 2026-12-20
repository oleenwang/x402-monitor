# x402 Public Reliability Monitor

A small, self-contained monitor that sends **unpaid** HTTP probes to a fixed, hand-curated list of public x402 v2 endpoints, grades their challenge conformance, and writes a static dashboard plus JSON snapshots. It is the "x402 public reliability monitor" promised in the DocSmith Charter grant pitch.

**Status (2026-12-20):** built and tested (20 unit tests pass). Published on GitHub Pages at https://oleenwang.github.io/x402-monitor/ (public repo: https://github.com/oleenwang/x402-monitor); a manual `monitor.yml` run produced the second snapshot at 14:01:01Z. The Charter home has not been provisioned yet, so home deployment is pending. See [deploy.md](deploy.md) for the runbook.

## Why

x402 sellers advertise machine-readable payment challenges. Before a buyer pays, the cheapest useful question is: *does this endpoint present a well-formed x402 v2 challenge to an unpaid client?* This monitor answers that narrow question repeatedly for a small public sample — our own DocSmith endpoints and a few known third-party x402 services — and publishes what was observed at each timestamp. It is a conformance observation, not an endorsement or a delivery guarantee.

The check logic is adapted from DocSmith's hosted free checker (`venture/ops/x402check/check_server.py`): the same 14 checks, grade boundaries, SSRF guard, GET-then-POST fallback, first-`accepts`-only rule, and Permit2 exemption. The transport is changed to `urllib` so `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` are honoured by default.

## Requirements

- Python 3.11+ (standard library only; target Debian box runs `python3.13`, local tests here ran on the bundled CPython 3.12.14).
- No `pip install`, no third-party packages, no credentials, no wallet.
- Outbound HTTPS (direct or through the environment's HTTP proxy).

## Quick start

From this directory (`venture/products/x402-monitor/`):

```bash
# show the fixed list without any network request or file write
python3 monitor.py run --endpoints endpoints.json --out site/ --dry-run

# real probe: writes site/latest.json, appends site/history.jsonl, renders the HTML
python3 monitor.py run --endpoints endpoints.json --out site/ --timeout 10

# offline unit tests (loopback mock HTTP servers only)
python3 -m unittest discover -s tests -v
```

On the Windows workspace host the `python`/`python3` Start Menu shims are not installed; the commands above were run with the bundled Python at `C:\Users\oleen\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe`. On the Debian Charter home use `python3`.

A full run against the 13 curated endpoints took about 47 seconds here (mostly network latency; the script is sequential and low-rate).

## Outputs

All outputs go under `--out` (normally `site/`):

| File | What it is |
| --- | --- |
| `latest.json` | Complete result of the most recent run: run timestamp, monitor version, one record per endpoint, and summary counts. |
| `history.jsonl` | Append-only history: **one compact JSON object per endpoint per run**. |
| `index.html` | Self-contained dashboard: inline CSS, no external assets/CDN, readable without JavaScript. A tiny inline script adds an optional grade filter. |
| `methodology.html` | Standalone what-is-checked / what-is-NOT-checked / limits page (same inline CSS, no JS). The dashboard links to it and summarises the disclaimer. |
| `endpoints.json` | Snapshot of the fixed endpoint list used for the run. |

### `latest.json` schema

```json
{
  "generated_at": "2026-12-20T13:26:30Z",
  "monitor_version": "1.0",
  "endpoints": [
    {
      "id": "docsmith-text-extract",
      "url": "https://47.85.56.25.sslip.io/v1/text/extract",
      "label": "DocSmith (our service)",
      "status": 402,
      "grade": "A",
      "score": "14/14",
      "passed": 14,
      "total": 14,
      "failing": [],
      "checked_at": "2026-12-20T13:26:30Z",
      "latency_ms": 4236,
      "error": null,
      "note": "…",
      "checks": [{"id": "http_402", "name": "…", "status": "pass", "detail": "…"}]
    }
  ],
  "summary": {
    "total_endpoints": 13,
    "grades": {"A": 11, "B": 2, "C": 0, "F": 0},
    "total_passed_checks": 176,
    "total_checks": 182,
    "http_402": 13,
    "errors": 0
  }
}
```

Field notes (all values are computed from the actual responses of that run; nothing is estimated):

- `label` is the input's `owner_label`; `note` and `checks` are extra descriptive fields. `checks` carries the per-check `pass` / `fail` / `skip` status and the observation text (the checker's hints are omitted to keep the output small).
- `status` is the HTTP status of the graded response, or `null` when no usable HTTP response was received.
- `score` is the string `"passed/total"` (same convention as the checker); `passed` and `total` are integers and `total` is 14.
- `failing` lists the ids of checks whose status is `fail`, in report order. Skipped checks are **not** in `failing` and never count as passed.
- `error` is `null` normally. It is a string when no usable HTTP response was received (DNS failure, connection failure, timeout, redirect-limit failure); such an endpoint gets grade `F`, `status: null`, and the observations are recorded honestly. A non-402 HTTP response is an observation, not an `error`.
- `checked_at` is the UTC timestamp when that endpoint's check started; `generated_at` is the run timestamp.
- `latency_ms` is the wall-clock duration of the whole probe for that endpoint (unpaid GET, any POST fallback, discovery request, local validation), rounded to the nearest millisecond. It is **not** paid-call latency.
- `summary` is computed from the endpoint records: total endpoint count, grade counts, summed passed checks, summed possible checks (14 × endpoints), how many endpoints ended with HTTP 402 as the graded status, and how many records carry a non-null `error`.

### `history.jsonl` schema

Each run appends one compact line per endpoint, in endpoint order:

```json
{"generated_at":"2026-12-20T13:26:30Z","id":"docsmith-text-extract","grade":"A","score":"14/14","passed":14,"total":14,"status":402,"failing":[],"latency_ms":4236,"error":null}
```

The file is opened in append mode; existing lines are never rewritten, and no back-filled or synthetic records are created. `generated_at` matches the run's `latest.json`. The file grows by one line per endpoint per run (~2–3 KB per run for the current 13 endpoints). No automatic rotation is built in: for a long-running deployment keep `site/` under ~150 KB by archiving or trimming old history lines, or accept the growth. The current first-run `site/` totals **135,906 bytes** across all five files.

## Checks and grades

Fourteen checks in report order (identical ids and logic to the checker):

1. `http_402` — returns HTTP 402 for an unpaid request
2. `payment_required_header` — `PAYMENT-REQUIRED` header decodes to a JSON object
3. `x402_version` — `x402Version` is the integer 2
4. `resource_object` — `resource` is an object with a non-empty `url` string
5. `accepts_array` — `accepts` is a non-empty array
6. `scheme_exact` — `accepts[0].scheme` is `"exact"`
7. `network_caip2` — network is a valid CAIP-2 id
8. `asset_format` — asset address format matches the network (EVM `0x` + 40 hex, or base58 Solana mint)
9. `payto_format` — `payTo` present and format matches the network
10. `amount_atomic` — positive integer string in atomic units (`amount` and/or `maxAmountRequired`; decimals or zero fail)
11. `extra_name` — EVM exact `extra.name` present
12. `extra_version` — EVM exact `extra.version` present
13. `response_body_json` — 402 response body is a non-empty JSON object (bodies over 64 KiB are not parsed and fail)
14. `discovery_document` — origin `/.well-known/x402` returns HTTP 200

Rules inherited from the checker: only `accepts[0]` is inspected; Permit2 exemption — when `extra.assetTransferMethod == "permit2"`, `extra.name` and `extra.version` are treated as not required (both checks pass with that reason); EVM exact without Permit2 requires both.

Grading:

- **A** — all 14 checks pass.
- **B** — the core handshake passes and 11–13 checks pass.
- **C** — the core handshake passes and 7–10 checks pass.
- **F** — the core handshake fails, or fewer than 7 checks pass. No usable HTTP response is also F with `error` recorded.

"Core handshake" means `http_402` and `payment_required_header` both pass. Grades describe unpaid challenge conformance only; see [methodology.html](site/methodology.html) and the limits below.

## How a probe works

1. **Unpaid GET** to the endpoint URL. No payment signature, authorization, API key, cookie, or credential is sent.
2. **One unpaid POST fallback** with body `{}` and `Content-Type: application/json`, only if the GET did not return HTTP 402. If the GET already returned 402, the GET is graded and no POST is sent.
3. **Discovery GET** to `/.well-known/x402` on the endpoint's origin (HTTPS in production; plain HTTP only for the loopback test mock). Only the HTTP 200 status is checked.
4. Redirects (301/302/303/307/308 with `Location`) are followed up to 3 hops, re-validated at every hop, with the checker's POST→GET semantics on 301/302/303. The timeout is a total per-request deadline across a redirect chain. Timeouts default to 10 s (`--timeout`).
5. The body is read up to 64 KiB + 1 byte to detect truncation. The body is only parsed for the graded response.
6. Every request uses `User-Agent: x402-reliability-monitor/1.0 (+https://github.com/oleenwang)` so operators can recognise and rate-limit it.

### Transport, proxies, SSRF guard

- Production requests go through `urllib.request`, so environment `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` (either case; and platform proxy settings) are honoured. No proxy argument is needed. A fresh opener per fetch picks up the current environment.
- The checker's SSRF guard is kept: the URL is parsed (http/https only, no embedded credentials, length and whitespace limits), the host is resolved on the monitor host, and every resolved address must be public. Every redirect hop is checked again. With an upstream proxy the proxy makes the final TCP connection, so the guard validates the target before handing it on; the curated list is fixed, public and https-only by design.
- `X402MONITOR_ALLOW_LOCAL=1` is **test-only**: it allows loopback/private targets (for the mock server tests) and bypasses environment proxies for that local run. It is never set by the CLI or the docs' deployment examples. The CLI prints a warning when it is set.
- An invalid or SSRF-blocked endpoint URL aborts the run with a non-zero exit code rather than being published. Network unreachability of a valid public endpoint is recorded as an honest grade-F error as described above.
- Standard library only: `urllib.request`, `http.client`, `ssl`, `socket`, `base64`, `json`, `ipaddress`, `html`, `argparse`, etc.

## The curated endpoint list (`endpoints.json`)

13 entries, all public `https://` URLs, no private/internal targets:

- **DocSmith (our service) — 7 endpoints.** At build time on 2026-12-20 we fetched `https://47.85.56.25.sslip.io/.well-known/x402` and took its 7 `resources`: `/v1/text/extract`, `/v1/table/normalize`, `/v1/invoice/parse`, `/v1/document/preview`, `/v1/audit/endpoint`, `/v1/audit/batch`, `/v1/x402/reliability-report`. All 7 were cross-checked against `https://47.85.56.25.sslip.io/v1/pricing`. `/.well-known/agent.json` also mentions the main routes (it does not list `/v1/document/preview`, which is confirmed by the discovery document and pricing page). The fallback paths named in the brief are all covered; `/v1/document/preview` comes from the fetched discovery document.
- **SKDataLabs (third party) — 4 endpoints.** `https://api.skdatalabs.com/v1/accounting/stablecoin-reconcile`, `/v1/b2b/leads`, `/v1/b2b/partners`, `/v1/b2b/federal-award-winners`.
- **PopaDex (third party) — 2 endpoints.** `https://app.popadex.com/api/v1/calculations/disposable_income_compare`, `https://app.popadex.com/api/v1/calculations/tax_estimate`.

Operator labels state who is believed to operate the endpoint (`DocSmith (our service)`, `SKDataLabs (third party)`, `PopaDex (third party)`); they are descriptive, not verified identity. Third-party endpoints are independent public services, not operated by us and not endorsed by inclusion.

Editing the list: keep it public, fixed and small. The shipped-list test in `tests/test_monitor.py` asserts the current 13 ids/URLs/labels; update it deliberately if the curated list changes.

## First real run (evidence)

Command executed from `venture/products/x402-monitor/` on 2026-12-20:

```bash
python3 monitor.py run --endpoints endpoints.json --out site/ --timeout 10
```

Result recorded in `site/latest.json` (`generated_at: 2026-12-20T13:26:30Z`):

| Grade | Count | Endpoints |
| --- | --- | --- |
| A (14/14) | 11 | 7 DocSmith + 4 SKDataLabs |
| B (11/14) | 2 | both PopaDex |
| C | 0 | — |
| F | 0 | — |

- 176 of 182 checks passed; all 13 endpoints ended with HTTP 402; 0 errors (none blocked our IP on this run).
- DocSmith and SKDataLabs: all 14 checks passed, including `/.well-known/x402` returning HTTP 200.
- PopaDex (both): GET returned HTTP 404, so the POST fallback was used and returned HTTP 402 with a decodable challenge. The graded checks failed only `extra_name` and `extra_version` (`extra` missing/not an object) and `discovery_document` (the origin's `/.well-known/x402` returned HTTP 204, not 200).
- Site total: 135,906 bytes (`index.html` 68,327; `latest.json` 46,130; `methodology.html` 15,017; `endpoints.json` 3,985; `history.jsonl` 2,447 — 13 lines).
- Test evidence: `TEST_OUTPUT.txt` — `Ran 20 tests … OK` (unittest, loopback mocks only, Python 3.12.14).

These are point-in-time observations and may change. They say nothing about whether any service delivers after payment.

## Limits (summary; full text in `methodology.html`)

- **Unpaid challenge only.** No payment, signing, wallet, settlement, or post-payment delivery/quality is tested. No claim is made that any service delivers after payment.
- **First `accepts` option only.** Other payment options and methods are not explored.
- **Fixed, low-rate, manual sample.** Not a census, ranking, or random sample; history contains only runs that actually happened.
- **Third-party public services.** Inclusion is not endorsement or verified ownership. Operator labels are descriptive.
- **Observations at a timestamp, and may change.** An error may reflect the monitor's egress IP/proxy/network being blocked or degraded, not necessarily the seller.
- **`latency_ms` is whole-probe wall time**, not paid-call latency.
- **No load, security, privacy, legal, SLA, or discovery-catalog testing.**

## Repository layout

```
x402-monitor/
├── monitor.py              # CLI + check logic + site renderer (stdlib only)
├── endpoints.json          # fixed curated public endpoint list
├── README.md               # this file
├── deploy.md               # Charter home deployment runbook (not executed yet)
├── LICENSE                 # MIT
├── TEST_OUTPUT.txt         # output of the offline unittest suite (20 tests OK)
├── tests/test_monitor.py   # offline unittest suite with loopback mock server
└── site/                   # first real run outputs (ready to publish)
    ├── index.html
    ├── methodology.html
    ├── latest.json
    ├── history.jsonl
    └── endpoints.json
```

## Lifecycle

1. Curate/edit `endpoints.json` (public URLs only) and update the shipped-list test if needed.
2. Run the offline tests; run `monitor.py run …` locally if desired.
3. Deploy the folder to the Charter home once provisioned and expose `site/*` via Charter's `staticWeb` directory (see [deploy.md](deploy.md)).
4. Each scheduled run probes the fixed list again: `latest.json` and HTML are replaced atomically; `history.jsonl` is appended to.
5. To stop, remove the loop/cron entry on the home. Nothing runs outside the life of the home's lease/awake window.

## Not done yet

- Charter home deployment and staticWeb publishing (home not provisioned).
- Installing any periodic loop/cron on a host.
- GitHub repository/remote/pages publication.
- Any automated discovery beyond the fixed list, and any paid or delivery testing (deliberately out of scope).
- Only one real sample (13 endpoints) has been collected so far; repeated runs will build history.

## License

MIT — see [LICENSE](LICENSE).
