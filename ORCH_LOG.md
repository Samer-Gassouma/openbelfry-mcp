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

### 6. Browser-based Belfry Sign-In setup & login flow (browserFlow upgrade)
- **New `src/auth/browserFlow.ts`**: `runBrowserAuthFlow(options)` shared by `setup` and `login`.
  - Discovery (`GET /.well-known/belfry.json`) with `belfryOrigin` / `appsOrigin` /
    `discoveryUrl` overrides for local/mock tests; supports `connect` and `oauth` endpoints.
  - Ephemeral `127.0.0.1` callback server (`/callback`, port `0` default or `--port <n>`) that
    always closes cleanly via `server.closeAllConnections?.()`.
  - `openBrowser(url)` helper (`xdg-open` / `open` / `cmd /c start "" <url>`) skipped with
    `noBrowser` (`--no-browser`) or when the test hook `onAuthorizeUrl` is provided.
  - Silent-first `prompt=none` flow with PKCE S256 + random state. On immediate code callback:
    strict constant-time `state` check, code+verifier exchange at `/connect/token` (or
    `/api/oauth/token`), 0600 session save, self-contained HTTP 200 HTML page
    `Signed in to OpenBelfry as <npub> — you can close this tab.`
  - `error=login_required` fallback: validates state first, generates a fresh PKCE
    verifier/challenge and fresh state, responds `302 Found` straight to the interactive
    authorize URL without `prompt=none`, then completes the interactive callback.
  - State mismatch on either `?code=...` or `?error=login_required` returns HTTP 400 HTML
    (CSRF) with no redirect and saves no session. Other OAuth errors / timeouts serve HTML error
    pages and reject with the direct interactive sign-in URL plus the
    `https://belfry.<domain>/apps` admin approval note.
- **CLI (`src/cli.ts`)**:
  - New `openbelfry-mcp setup --belfry <domain> [--mode connect|oauth]
    [--client claude|cursor|codex|opencode|all|none] [--write-config] [--interactive]
    [--no-browser] [--port <n>] [--timeout <sec>]` runs the shared flow, then prints or writes
    ready-to-paste MCP configs (Claude command/JSON, Cursor JSON, Codex TOML, OpenCode JSON).
  - `openbelfry-mcp login` uses the same `runBrowserAuthFlow` while preserving headless
    `--token` / `--pubkey` / `--bunker-url` / `--nip98-secret` / `--expires-at` flags.
  - `status` / error guidance now points at `openbelfry-mcp setup --belfry <domain>`.
- **MCP tools (`src/tools/authTools.ts`, `src/server.ts`)**:
  - `whoami`, `check_pass`, `export_data_csv` remain strictly fail-closed (`isError: true`) with
    updated setup-command guidance.
  - Added non-blocking `connect_belfry({ domain?, mode? })`: returns
    `{authenticated: true, domain, pubkey, npub, mode, expiresAt}` for a valid session, else
    structured setup instructions with the exact CLI command and Belfry authorize URL.
  - Server instructions updated to 10 tools.
- **Tests**:
  - New `tests/setup-flow.test.ts` (7 tests) against a real local mock Belfry HTTP server:
    silent logged-in flow (session 0600 + npub HTML + PKCE verification), `login_required` ->
    automatic 302 to interactive URL with fresh state/challenge/verifier, state mismatch on
    `?code` and on `?error=login_required` (HTTP 400, no session, no redirect), `--interactive`
    skipping `prompt=none`, `access_denied` error HTML/rejection with direct URL + approval
    note, and timeout cleanup.
  - `tests/mcp-stdio.test.ts` now verifies all 10 tools registered and exercises
    `connect_belfry` unauthenticated guidance + authenticated session summary.
  - `tests/auth.test.ts` and fail-closed assertions updated to `openbelfry-mcp setup`.
- **Docs**: `README.md` rewritten to lead with the 1-command `openbelfry-mcp setup --belfry
  <domain>` browser auth + MCP setup flow, explaining `prompt=none` silent session reuse vs
  interactive fallback, all options/clients, and all 10 tools.

Final verification: `npm run typecheck && npm run build && npm test`

```
 ✓ tests/csv.test.ts (6 tests)
 ✓ tests/bm25.test.ts (8 tests)
 ✓ tests/auth.test.ts (16 tests)
 ✓ tests/setup-flow.test.ts (7 tests)
 ✓ tests/mcp-stdio.test.ts (7 tests)

 Test Files  5 passed (5)
      Tests  44 passed (44)
   Duration  ~4.9s
```

CLI smoke test (`setup --no-browser --client claude` against a local mock Belfry) also passed:
`prompt=none` silent reuse, session saved in `connect` mode with bunker URL, config printed.
No git init/commit performed.

### 7. Browser auth default flow fix: normal `/connect/authorize`, fixed callback port 43123, opt-in `--silent`
- **Why**: `belfry_onboarding/connect.py` (`/connect/authorize`) returns HTTP 403 for
  `prompt=none` when the app (`redirect_uri`) is not approved yet. The normal authorize page
  (no `prompt`) already handles an existing browser session (`known_member`) or asks to sign in,
  and shows the approval/request UI for unapproved apps.
- **`src/auth/browserFlow.ts`**:
  - Default flow now opens `/connect/authorize` **without** `prompt=none` (no silent leg).
  - New opt-in `silent?: boolean` option (`--silent`): sends `prompt=none` first and keeps the
    `error=login_required` → 302 to the interactive authorize URL (fresh PKCE + state) fallback.
  - `interactive?: boolean` remains accepted as a no-op alias for the default flow.
  - Default callback port is now **43123** (`http://127.0.0.1:43123/callback`), overridable
    with `port` / `--port <n>` (`0` = ephemeral).
  - On `EADDRINUSE` for a non-ephemeral requested port, retries on an ephemeral port and logs to
    stderr: the port that was already in use, the bound ephemeral port, the fallback
    `redirect_uri`, and that it needs its own one-time approval at `https://belfry.<domain>/apps`.
  - Prints the callback `redirect_uri` and the one-time approval note
    (`https://belfry.<domain>/apps`) via `onStatus`.
- **`src/cli.ts`**:
  - Added `--silent` flag; kept `--interactive` accepted as a no-op alias.
  - `--port` now defaults to `43123` (was ephemeral); setup/login help updated to describe the
    normal authorize flow, fixed default port, ephemeral fallback logging, `--silent`, and
    one-time approval at `https://belfry.<domain>/apps`.
- **Tests (`tests/setup-flow.test.ts`, now 10 tests)**:
  - Default flow sends no `prompt=none` and completes through the normal authorize path.
  - `--silent` immediate code flow and `--silent` `login_required` → 302 interactive fallback
    (both retained); state-mismatch CSRF tests retained.
  - Requested deterministic port binds and appears in `redirect_uri`; status output includes the
    `redirect_uri` + one-time approval note.
  - Busy requested port falls back cleanly to an ephemeral port, completes, and logs the bound
    port + approval note to stderr.
  - All tests use explicit OS-allocated free ports and never assume 43123 is free.
- **Docs**: `README.md` updated (default `/connect/authorize` flow, default port `43123`,
  ephemeral fallback, `--silent`, `--interactive` alias, one-time approval at
  `belfry.<domain>/apps`); this log updated.

Final verification: `npm run typecheck && npm run build && npm test`

```
 ✓ tests/csv.test.ts (6 tests)
 ✓ tests/bm25.test.ts (8 tests)
 ✓ tests/auth.test.ts (16 tests)
 ✓ tests/setup-flow.test.ts (10 tests)
 ✓ tests/mcp-stdio.test.ts (7 tests)

 Test Files  5 passed (5)
      Tests  47 passed (47)
   Duration  ~3.5s
```

No git commit performed.

### 8. Zero-flag default Belfry domain (`valleyofthecommons.com`) + VS Code client config
- **Default domain**: added `DEFAULT_BELFRY_DOMAIN` and `resolveBelfryDomain(belfryArg?)` in
  `src/auth/session.ts` — precedence is `--belfry`, then `OPENBELFRY_DOMAIN`, then
  `valleyofthecommons.com`. `setup` and `login` now work with zero arguments; `cli.ts`,
  `connect_belfry` (domain optional), `setupCommand` and all error/help/guidance messages use
  the resolver. `--belfry` is presented only as an optional override for self-hosted/local
  belfries. Added `OPENBELFRY_ORIGIN` as the local/mock discovery-origin override.
- **`--client vscode`**: added `vscode` to `--client` (`claude|cursor|codex|vscode|opencode|all|none`,
  included in `all`) printing/merging `{"servers":{"openbelfry":{"type":"stdio","command":"node",
  "args":["<abs dist/cli.js>"]}}}` into `.vscode/mcp.json` with `--write-config`.
- **Tests** (`tests/auth.test.ts` 19, `tests/setup-flow.test.ts` 14, `tests/mcp-stdio.test.ts` 7):
  resolver default/env/flag precedence; zero-flag CLI `setup` and `login` against a mock via
  `OPENBELFRY_ORIGIN`; `--client vscode` printed JSON (`servers.openbelfry.type === "stdio"`) and
  `--write-config` merge of existing `.vscode/mcp.json` servers; `connect_belfry` without a
  domain returns `valleyofthecommons.com` + `openbelfry-mcp setup` guidance.
- **Docs**: `README.md` now leads with zero-flag `openbelfry-mcp setup`, documents the default
  domain/optional `--belfry`, and adds a VS Code configuration section.
- **Verification**: `npm run typecheck && npm run build && npm test` — 5 files, 54/54 tests pass.
No git commit performed.
