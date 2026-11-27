# Integration tests

End-to-end tests that run the whole Pillar stack in Docker: the Python agent,
the REST API, the PHP WAF sensor, and a mock threat-intel server.

These prove the pieces work **together**, which unit tests cannot.

## Run

```bash
# from the repo root
.venv\Scripts\python.exe -m pytest tests/integration -v
```

The suite brings the stack up once per session (`docker compose up -d --wait`),
waits for every service to answer `/health`, runs the tests, and tears
everything down in a `finally` — including volumes — even when a test fails.

**Without Docker the whole directory skips**, with a clear reason. A missing
`docker` binary, a stopped daemon, or a Compose v1 CLI all skip rather than fail.

## What runs

| Service | Image | Role |
|---|---|---|
| `agent` | `python:3.12-slim` | `uvicorn pillar.api.app:app` on 8410 |
| `php` | `php:8.3-cli` | `php -S` with the sensor as `auto_prepend_file`, block mode on 8080 and monitor mode on 8081 |
| `feeds` | `python:3.12-slim` | Mock abuse.ch feed server on 9000 |

`/home` is a **named volume** shared by `agent` and `php`, so a file quarantined
by the agent really disappears from the web root the PHP server serves. Every
file assertion goes through `docker compose exec`, never the host filesystem.

## What each test proves

### `test_e2e_scan.py`
The scanner works on a realistic cPanel tree (`/home/{alice,bob,carol,dave}`):

- a clean PHP file is clean
- a synthetic webshell is malicious, by YARA **and** heuristics
- an EICAR file is detected
- a `.htaccess` hijack is caught
- `vendor/` and `node_modules/` are skipped
- the CLI and the API agree on the same file

### `test_e2e_api.py`
The REST API contract:

- `/health` is open; every other endpoint returns 401 without a token
- a wrong token is rejected with `WWW-Authenticate: Bearer`
- `/scan` rejects a path outside `PILLAR_API_SCAN_ROOTS` with 403
- `/scan` persists non-clean findings, so `/findings` returns them
- `/waf/inspect` blocks SQLi and allows benign traffic
- `/waf/event` records an event that `/waf/events` then lists
- `/watch/register` → `/watch` → `/watch/unregister` round-trips
- unknown request fields return 422

### `test_e2e_waf.py`
The PHP sensor against a real PHP server:

- **block mode**: SQLi, XSS, PHP injection and traversal all return **403**
- traversal is ignored on a parameter name that is not path-like
- a POST body and a cookie are inspected, not just the query string
- a PHP-injection User-Agent is blocked
- **monitor mode**: the same attacks are **served** (200) but logged
- the agent records the block, and a clean request records nothing
- the sensor survives an unreachable agent (fail-open)
- the sensor and the agent agree on the same payload

### `test_e2e_quarantine.py`
The quarantine round-trip:

- `pillar scan --mode active` moves the file out of the web root
- the PHP server then returns `served: null` for that path
- the vault record carries the original path, SHA-256 and verdict
- `pillar quarantine restore` puts the **exact bytes** back
- the PHP server serves it again
- the file mode is preserved (the vault sets 000; restore puts it back)
- restoring twice returns 409
- the API can list and restore too

### `test_e2e_intel.py`
The intel pipeline against the mock feed server:

- `pillar intel sync` populates the cache from the mocked MalwareBazaar,
  YARAify and URLhaus endpoints
- the EICAR hash is in the cache afterwards
- scanning the EICAR file is then detected **by hash**, not by YARA
- the finding is persisted with the matching SHA-256
- a file with a cached hash is detected regardless of its path
- the mock server answers for the real abuse.ch hostnames

## Fixtures

`fixtures/cpanel_tree/` is a fake `/home` layout:

| Account | Content | Expected |
|---|---|---|
| `alice` | `index.php`, `wp-config.php`, `assets/app.js` | clean |
| `bob` | `index.php`, `shell.php` | `shell.php` malicious |
| `carol` | `index.php`, `eicar.txt` | `eicar.txt` malicious |
| `dave` | `index.php`, `.htaccess` | `.htaccess` malicious |

`fixtures/mock_feeds/` holds canned feed responses, including the real EICAR
SHA-256 (`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`).

## Known limitations

- **No real cPanel.** The layout mimics `/home/<user>/public_html` but there is
  no WHM, no `whmapi1`, no EA4 PHP. The Perl plugins are tested separately with
  mocked `HTTP::Tiny`.
- **No real malware.** EICAR and synthetic webshells only. Real samples are
  never committed and never fetched in CI.
- **Mocked feeds.** The feed server serves canned responses, so a change to
  abuse.ch's real format would not be caught here. The unit tests in
  `tests/test_intel_feeds.py` cover the parsing.
- **`php -S` is single-threaded.** Fine for these assertions, not a load test.
- **The C extension is not exercised.** It is tested with `.phpt` files in
  `waf/ext/tests/` on PHP 8.1–8.4.

## Debugging a failure

```bash
# keep the stack up after a failure
docker compose -f tests/integration/docker-compose.yml up -d --wait

# look at what the agent saw
docker compose -f tests/integration/docker-compose.yml logs agent --tail 100

# poke at the API directly
curl -H "Authorization: Bearer integration-test-token" http://127.0.0.1:8410/status

# tear down
docker compose -f tests/integration/docker-compose.yml down -v
```

The token defaults to `integration-test-token`; override with
`PILLAR_API_TOKEN` in the environment.
