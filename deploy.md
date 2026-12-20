# Deploying the x402 Public Reliability Monitor on a Charter home

**Status of this runbook:** written for the future deployment, **not executed yet**. The Charter home has not been provisioned at the time of writing; nothing here was run against any host, nginx was not touched, and no GitHub repository was created or pushed.

The monitor is a plain folder: one Python file plus docs, tests, and the generated `site/`. It needs only `python3` (3.13 on the Debian Charter home) and the standard library — no `pip`, no build step, no daemon, no inbound port, no secrets, no wallet.

Replace placeholders in angle brackets (`<charter-home-ssh-host>`, `<tenant>`, `<home-address>`) with the values Charter assigns once the home exists.

## 1. Copy the folder over SSH

Run from the workspace machine, from `venture/products/` (the folder is `x402-monitor`):

```bash
scp -r ./x402-monitor <tenant>@<charter-home-ssh-host>:/home/tenant/x402-monitor
```

If the home's login user or home directory differs, use that user's real home path (for example `~/x402-monitor`). The copy carries `monitor.py`, `endpoints.json`, `tests/`, `site/` (with the first local run), `README.md`, `deploy.md`, `LICENSE`, and `TEST_OUTPUT.txt`. Nothing outside that folder is needed.

## 2. Log in, verify, and run once

```bash
ssh <tenant>@<charter-home-ssh-host>
cd /home/tenant/x402-monitor

python3 --version                       # expect Python 3.13.x
python3 monitor.py run --endpoints endpoints.json --out site/ --dry-run
python3 -m unittest discover -s tests -v   # offline; loopback mocks only
python3 monitor.py run --endpoints endpoints.json --out site/ --timeout 10
```

Expected first-run summary (the values in the committed `site/latest.json` from the workspace run): `A=11 B=2 C=0 F=0`, checks `176/182`, HTTP 402: 13, errors 0. The run takes under a minute here; if an endpoint is slow or blocked, its honest error / lower grade is recorded and the run still exits 0.

### Proxy and egress

`monitor.py` uses `urllib`, which reads `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` (upper- or lower-case) from the environment. If the Charter home reaches the internet only through a proxy, export them in the shell before running, or define them for the scheduler (see below):

```bash
export HTTPS_PROXY="http://<proxy-host>:<port>"
export HTTP_PROXY="$HTTPS_PROXY"
export NO_PROXY="localhost,127.0.0.1"
python3 -c 'import urllib.request; print(urllib.request.getproxies())'   # sanity check
```

Do not put proxy credentials in `monitor.py`, `endpoints.json`, or the repo; if the proxy needs authentication, keep it in the home's environment or a mode-600 env file outside the published folder. If the home has no proxy, export nothing. `X402MONITOR_ALLOW_LOCAL` must **not** be set in production (it is test-only and disables the private-target guard).

## 3. staticWeb: publish `site/*` to `/home/tenant/charter-public/`

Charter's `staticWeb` serves files from `/home/tenant/charter-public/` at the home's HTTPS address. There is no nginx or web-server config to edit on our side: just copy the generated static files there.

```bash
mkdir -p /home/tenant/charter-public
cp -a /home/tenant/x402-monitor/site/. /home/tenant/charter-public/
ls -l /home/tenant/charter-public/
```

(Use the `charter-public` path assigned by Charter if it differs; the brief specifies `/home/tenant/charter-public/`.)

Verify from outside the home against the HTTPS address Charter assigns (not localhost, and not any existing Alibaba/Tencent host):

```bash
curl -fsS https://<home-address>/ | head -n 5
curl -fsS https://<home-address>/latest.json | python3 -m json.tool | head -n 20
curl -fsS -o /dev/null -w '%{http_code}\n' https://<home-address>/methodology.html
```

All five files are static: `index.html`, `methodology.html`, `latest.json`, `history.jsonl`, `endpoints.json`. The HTML loads no external assets or CDNs. Re-copy `site/.` after every successful run so the published dashboard stays in sync with `latest.json` and `history.jsonl`.

Size note: the first-run `site/` is 135,906 bytes, under the ~150 KB target. Each run appends ~2.4 KB of history lines to `site/history.jsonl`. For a long-running schedule either accept that growth or archive/trim old lines in the published copy so the public directory stays near the target; never invent or edit observations.

## 4. Running periodically (only while the home is awake)

A Charter home is lease-bound: the runtime carries lease context such as `CHARTER_LEASE_ID` (and other `CHARTER_*` values Charter injects), and the home — along with any loop or cron job on it — only runs while the home is awake and the lease is active. When the home sleeps or the lease ends, the loop stops; whether it restarts on the next wake depends on Charter re-running the boot script. The monitor itself needs no lease id or credentials, so never hard-code `CHARTER_LEASE_ID` or other runtime values into this repo or the published site. To inspect what the runtime provides on the provisioned home, run `env | grep '^CHARTER_'` there (avoid pasting secrets into logs).

Pick one of the two options below. Keep the cadence polite and low-rate: every 30 minutes (`1800` s) or hourly is plenty for 13 endpoints (each run makes roughly 14–26 HTTP requests once the discovery requests are counted). Do not schedule minute-level polling.

### Option A — loop in `~/.charter/boot.sh`

`~/.charter/boot.sh` is the home's boot script. Append a guarded loop, started once, that runs a probe, publishes the result, sleeps, and repeats for as long as the home is awake:

```bash
# >>> x402 public reliability monitor >>>
(
  # Single instance even if boot.sh is re-run while a loop is still alive.
  flock -n 9 || exit 0
  cd /home/tenant/x402-monitor || exit 1
  while true; do
    if python3 monitor.py run --endpoints endpoints.json --out site/ --timeout 10 >> monitor.log 2>&1; then
      mkdir -p /home/tenant/charter-public
      cp -a site/. /home/tenant/charter-public/ >> monitor.log 2>&1 || true
    fi
    sleep 1800
  done
) 9>/home/tenant/x402-monitor/.monitor.lock &
# <<< x402 public reliability monitor <<<
```

Notes:

- If the home reaches the network only via a proxy, export the proxy variables near the top of the snippet (inside the subshell, before the loop), or source a mode-600 env file created on the home. `boot.sh` may not inherit your interactive shell's exports.
- `flock` comes from Debian's `util-linux`; if it is unavailable, use a PID file or another single-instance guard.
- Backgrounding with `&` assumes the Charter boot environment lets children of `boot.sh` outlive the script. If Charter waits for `boot.sh` to finish and tears down its children, run the loop in the foreground (drop the surrounding `( … ) &`) or use whatever long-running mechanism the provisioned home provides. Check how Charter actually runs `boot.sh` before relying on detachment.
- If you want to be explicit about the lease, add a guard at the top of the snippet **only after verifying** the variable name on the provisioned home, e.g. `[ -n "${CHARTER_LEASE_ID:-}" ] || exit 0`.
- Stop it by removing the snippet and terminating the `monitor.py` / loop process on that home.

### Option B — cron (while the home is awake)

If the provisioned home has cron running while awake:

```cron
CRON_TZ=UTC
*/30 * * * * cd /home/tenant/x402-monitor && python3 monitor.py run --endpoints endpoints.json --out site/ --timeout 10 >> monitor.log 2>&1 && cp -a site/. /home/tenant/charter-public/
```

Cron jobs fire only while the home is awake; missed runs while asleep are not replayed. Cron's environment is minimal, so if a proxy is required set `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` in the crontab or source a mode-600 env file from the command (for example `. ./monitor.env;` after `cd`). Use absolute paths as above. Add a single-instance guard (for example `flock -n /tmp/x402-monitor.lock`) if a run could overlap a slow one.

### Logs and upkeep

- `monitor.log` accumulates one summary line per endpoint plus the final `Done:` line per run. Rotate or truncate it periodically; it is ignored by git.
- `site/history.jsonl` is append-only locally. Archive it if it grows large; see the size note above.
- If every endpoint suddenly errors or times out, check the home's egress/proxy first (`python3 -c 'import urllib.request; print(urllib.request.getproxies())'`, then a single probe). Errors are recorded honestly as grade F rather than hidden.

## 5. Publishing to GitHub later

No GitHub remote was created or touched in this build. When you decide to publish:

```bash
cd venture/products/x402-monitor          # on the workspace machine (or the home copy)
git init -b main
git status                                # review: only monitor.py, endpoints.json, tests, docs, site
git add monitor.py endpoints.json tests/test_monitor.py TEST_OUTPUT.txt \
        README.md deploy.md LICENSE .gitignore site
git commit -m "x402 public reliability monitor v1.0: first real run"
# create an empty repository on GitHub first, then:
git remote add origin git@github.com:<your-account-or-org>/x402-reliability-monitor.git
git push -u origin main
```

Before pushing, confirm the tree contains no secrets or credentials (the monitor uses none), no `monitor.log`, and no `__pycache__`; `.gitignore` covers those. Nothing in the folder contains a `.git` directory yet. Decide whether generated history belongs in version control — it grows every run; some operators commit only the code/docs and publish `site/` from the home instead. GitHub Pages is already enabled on this repo from `main:/docs` (https://oleenwang.github.io/x402-monitor/), and `.github/workflows/tests.yml` plus `.github/workflows/monitor.yml` (cron `17 */6 * * *`) are active; a manual dispatch succeeded and updated docs/. The Charter home's HTTPS address remains the primary deployment once provisioned.

## Rollback / removal

1. Remove the loop snippet from `~/.charter/boot.sh` or delete the crontab entry.
2. Stop any running `monitor.py` process on the home.
3. Remove the published files from `/home/tenant/charter-public/` if the site should go dark.
4. Keep or delete `/home/tenant/x402-monitor/` and its `monitor.log` as desired. Nothing on the Alibaba/Tencent hosts, nginx, or GitHub is involved.
