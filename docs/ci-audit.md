# Reporting-Only Runtime Behavioral Audit (`mcp-behave`)

`.github/workflows/mcp-behave-audit.yml` runs [`mcp-behave==0.8.0`](https://pypi.org/project/mcp-behave/0.8.0/) in **reporting-only mode** (`--fail-on never`) against `psql-mcp` and a disposable `postgres:16-alpine` service container on `ubuntu-latest`.

## What It Checks

- **Clean install & MCP startup:** Installs `psql-mcp` into an isolated venv and verifies `FastMCP` initialization and `query_ro` discovery.
- **Linux `LD_PRELOAD` behavioral observation:** Records file opens, `psql` subprocess launches, and PostgreSQL socket connections (`127.0.0.1:5432`) into `audit.json` and `audit.sarif` artifacts.
- **Incomplete-audit guard:** Fails the job if `syscalls_available` is not `true` or `tools_executed == 0`, while **not** failing PRs on finding severity.

## Interpreting Results & Known Limitations

- **Reporting-only:** Findings are uploaded as CI artifacts (`mcp-behave-audit-report`) for review; they do not block merges.
- **Expected `INFO` findings:** In `url_env` mode on Linux, `psql` subprocesses (`/usr/bin/psql`), `127.0.0.1:5432` network egress, and unconstrained `sql`/`mode` schema notices are expected `INFO` findings.
- **Coverage boundary:** `mcp-behave` observes `psql-mcp` and local `psql` client syscalls via `LD_PRELOAD` (it does not instrument inside the PostgreSQL server container, statically linked binaries, or direct raw syscalls). A clean report does not replace PostgreSQL role least privilege.
- **PR 1 dependency:** `uv pip install` pins `"mcp>=1.2.0,<2.0"` so this workflow remains self-contained regardless of whether PR 1 (`pyproject.toml` `<2.0` bound) is merged first; merging PR 1 first is recommended.
