# Orchestration Log — openbelfry-mcp

Date: 2026-12-21
Workspace: `/home/ivan/openbelfry-dev-kit/openbelfry-mcp` (no git init / no commits performed)

## Milestones

### 1. Repo inspection
- Enumerated source, scripts, tests, data, and `dist/` layout.
- Read `src/auth/session.ts`, `src/auth/belfryClient.ts`, `src/cli.ts`, `src/server.ts`,
  `src/tools/authTools.ts`, `src/tools/contextTools.ts`, `src/index/{builder,loader,schema}.ts`,
  `scripts/build-index.ts`, `package.json`, and all test files.
- Confirmed 9 tools (6 context, 3 authenticated), 4 test files, and an existing generated
  `data/index.json`.

### 2. Server / CLI / index implementation (verified in place)
- **Server** (`src/server.ts`): stdio default plus stateless Streamable HTTP at `/mcp`
  (`--http --port 3456`).
- **CLI** (`src/cli.ts`): `serve`/`--http`, `login --belfry <domain>` (connect/oauth PKCE S256
  browser flow and headless `--token`/`--pubkey`/`--bunker-url`/`--nip98-secret`), `status`,
  `logout`, `build-index`.
- **Index** (`scripts/build-index.ts` → `src/index/builder.ts`): deterministic `data/index.json`
  with architecture, repo maps, verified endpoint catalog, Caddyfile subdomains, bounded doc
  chunks, and feature recipes; env/flag overrides for repos dir and output path.
- **Tools**: 6 low-token context tools and 3 fail-closed authenticated tools
  (`whoami`, `check_pass`, `export_data_csv`) with session gating and RFC 4180 CSV.

### 3. Bug fixes
- **`normalizeBelfryInput` (`src/auth/session.ts`)**: previously stripped `belfry.` from any
  hostname, turning the 2-label apex `belfry.sh` into `sh` and also mangling
  `https://belfry.sh/`. Added `stripServiceLabel()` which removes leading
  `belfry.`/`apps.`/`pass.`/`chat.`/`login.`/`preview.` only when the hostname has 3+ labels.
  `belfry.sh` stays `belfry.sh`; `belfry.valleyofthecommons.com` → `valleyofthecommons.com`.
- **Test 6 hang (`tests/mcp-stdio.test.ts`: "status hides secrets and logout revokes + removes
  the session")**: the test ran the CLI via `spawnSync` while the mock Belfry HTTP server lived
  in the same Node process. `spawnSync` blocked the event loop, so the mock could never answer
  the child's `POST /api/oauth/revoke`, deadlocking both processes. Replaced `spawnSync` with
  async `promisify(execFile)` so the parent event loop keeps serving the mock. Removed the
  duplicated `not.toContain(TOKEN)` assertion.
- **Test 5 ("authenticated tools succeed against a mock Belfry with a session file")**: verified
  in isolation and in the full suite — session file's `belfryOrigin`/`apiBaseUrl` correctly point
  at the mock, all lookups (`/.well-known/belfry.json`, `/.well-known/nostr.json`,
  `/api/v1/me`, `/api/v1/whois`, `/api/v1/me/sessions`) hit `127.0.0.1`, and stdio client
  cleanup completes. No hang remains; test finishes in ~400 ms.

### 4. Documentation
- Wrote `README.md`: 1-minute install/build, CLI sign-in/status/logout and `--http` transport,
  ready-to-paste MCP configs for Claude Code, Cursor, Codex, and OpenCode pointing at
  `/home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js`, table of all 9 tools, and
  `npm run index` refresh workflow.
- Wrote `ORCH_LOG.md` (this file).

### 5. Full build & test verification
Command: `npm run typecheck && npm run build && npm test`

```
> openbelfry-mcp@0.1.0 typecheck
> tsc -p tsconfig.json --noEmit

> openbelfry-mcp@0.1.0 build
> tsc -p tsconfig.json

> openbelfry-mcp@0.1.0 test
> vitest run

 RUN  v3.2.7 /home/ivan/openbelfry-dev-kit/openbelfry-mcp

 ✓ tests/csv.test.ts (6 tests) 5ms
 ✓ tests/bm25.test.ts (8 tests) 39ms
 ✓ tests/auth.test.ts (16 tests) 26ms
 ✓ tests/mcp-stdio.test.ts (6 tests) 2501ms

 Test Files  4 passed (4)
      Tests  36 passed (36)
   Start at  19:04:02
   Duration  3.46s (transform 271ms, setup 0ms, collect 705ms, tests 2.57s, environment 1ms, prepare 453ms)
```

Result: typecheck clean, build clean, 36/36 tests passing in ~3.5s (< 10s target). No git
initialization or commits were performed.
