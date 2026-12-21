# openbelfry-mcp

Lightweight MCP server for OpenBelfry: six low-token context tools grounded in `data/index.json`
and four Belfry auth tools (`connect_belfry` plus fail-closed `whoami`, `check_pass`,
`export_data_csv`).

## One-command setup: browser sign-in + MCP config

```bash
openbelfry-mcp setup
```

Zero flags required: it signs in to `valleyofthecommons.com` by default. Use `--belfry <domain>`
only as an optional override for a self-hosted/local belfry, or set `OPENBELFRY_DOMAIN`.

`setup` does the whole flow in one go:

1. Discovers `GET https://<domain>/.well-known/belfry.json` (endpoints under `sign_in.connect`,
   API base, console/apps origins).
2. Starts a local callback server on `127.0.0.1` at the fixed default port **43123**
   (`http://127.0.0.1:43123/callback`, override with `--port <n>` or `0` for ephemeral) with
   PKCE S256 (`code_verifier`, `code_challenge`) and a random `state`. The printed `redirect_uri`
   must be **approved once** at `https://belfry.<domain>/apps`. If the requested port is busy
   (`EADDRINUSE`), the CLI falls back to an ephemeral port and logs the bound port + a note to
   stderr that the fallback redirect URI needs its own approval.
3. Opens the browser at Belfry's **normal** authorize page (`/connect/authorize` **without**
   `prompt=none`):
   - **Already signed in to Belfry in this browser:** Belfry's page reuses the existing browser
     session (`known_member`) and redirects back to `/callback?code=...&state=...`. The CLI
     validates `state` strictly, exchanges the code + verifier at `/connect/token` (or
     `/api/oauth/token`), saves the session to `~/.config/openbelfry-mcp/session.json` with
     `0600` permissions, and serves a self-contained HTML page:
     `Signed in to OpenBelfry as <npub> — you can close this tab.`
   - **Not signed in yet:** Belfry's normal sign-in page (email code, passkey, or one-tap) is
     shown, and for an unapproved app/redirect URI it shows the approval/request UI. This avoids
     the HTTP 403 that `prompt=none` returns when the app (`redirect_uri`) is not approved yet.
   - **Opt-in `--silent`:** instead tries `prompt=none` first. If the browser is not signed in,
     Belfry redirects the callback with `error=login_required`; the CLI validates `state`,
     generates a fresh PKCE pair + fresh `state`, and immediately answers with `302 Found` to
     the same authorize URL **without** `prompt=none`, landing on the normal sign-in page.
   - **Other errors / unapproved app / timeout:** a clear HTML error page is served and the CLI
     exits non-zero with the direct sign-in URL and a note that the app/redirect URI must be
     approved at `https://belfry.<domain>/apps`. State mismatches always return HTTP 400 (CSRF
     protection) and never save a session.
4. Prints ready-to-paste MCP client config for Claude Code, Cursor, Codex, VS Code and OpenCode
   (or writes it with `--write-config`).

### `setup` options

```
openbelfry-mcp setup [--belfry <domain>] [--mode connect|oauth]
  [--client claude|cursor|codex|vscode|opencode|all|none] [--write-config]
  [--silent] [--no-browser] [--port <n>] [--timeout <sec>]
```

| Option | Meaning |
| --- | --- |
| `--belfry <domain>` | Optional override for a self-hosted/local Belfry domain (or full `https://` URL for local/mock testing). Default: `valleyofthecommons.com`; also read from `OPENBELFRY_DOMAIN` (`--belfry` wins). |
| `--mode connect\|oauth` | `connect` (default) uses `belfry.<domain>/connect/{authorize,token}` and saves a `bunkerUrl`; `oauth` uses `apps.<domain>/api/oauth/*` and saves Bearer `accessToken` + `refreshToken`. |
| `--client <name>` | `claude`, `cursor`, `codex`, `vscode`, `opencode`, `all` (default, includes `vscode`), or `none`. |
| `--write-config` | Write config files instead of only printing snippets: Claude `.mcp.json`, Cursor `.cursor/mcp.json`, Codex `~/.codex/config.toml`, VS Code `.vscode/mcp.json` (merges existing servers), OpenCode `opencode.json`. |
| `--silent` | Opt-in: try `prompt=none` first; on `login_required`, 302 to the normal `/connect/authorize` page with fresh PKCE + state. |
| `--interactive` | Accepted as an alias for the default flow (no-op). |
| `--no-browser` | Do not launch a browser; print the authorize URL instead. |
| `--port <n>` | Local callback port (default `43123`; `0` = ephemeral). If busy, falls back to an ephemeral port and logs the bound port + approval note to stderr. |
| `--timeout <sec>` | Overall sign-in timeout in seconds (default `180`). |

Other flags: `--client-id <id>` (default `openbelfry-mcp`) and `--nip05 <name@domain>`.

### `login` (same flow, plus headless flags)

`openbelfry-mcp login` uses the exact same `runBrowserAuthFlow` as `setup` with the same
zero-flag default (`valleyofthecommons.com`) and optional `--belfry <domain>` override
(normal `/connect/authorize` page without `prompt=none` by default, opt-in `--silent` with
`login_required` → 302 fallback, default callback port `43123`, `redirect_uri` approved once at
`https://belfry.<domain>/apps`, state validation, 0600 session save) and also keeps headless
flags:

```bash
# Browser sign-in (same flow as setup, default valleyofthecommons.com)
openbelfry-mcp login
openbelfry-mcp login --belfry example.org --mode oauth

# Headless (no browser): save token/pubkey/bunker/NIP-98 key directly
openbelfry-mcp login --token <token> --pubkey <64-hex>
openbelfry-mcp login --belfry example.org --token <token> --pubkey <64-hex>
openbelfry-mcp login --belfry example.org --bunker-url 'bunker://...' --pubkey <64-hex>

# Show auth state without printing secrets
openbelfry-mcp status

# Revoke the token (best effort) and delete the local session
openbelfry-mcp logout
```

Headless flags: `--token`, `--pubkey`, `--bunker-url`, `--nip98-secret`, `--expires-at`.

The session is stored at `~/.config/openbelfry-mcp/session.json` (mode `0600`; override with
`OPENBELFRY_SESSION_PATH`). A bare 2-label domain like `belfry.sh` is kept as-is; service
prefixes (`belfry.`, `apps.`, `pass.`, …) are stripped only for 3+ label hostnames
(`belfry.valleyofthecommons.com` → `valleyofthecommons.com`). For local/mock testing the
discovery origin can be overridden with `OPENBELFRY_ORIGIN`.

## Install & build

```bash
cd /home/ivan/openbelfry-dev-kit/openbelfry-mcp
npm install && npm run index && npm run build
```

- `npm install` — dependencies (`@modelcontextprotocol/sdk`, `zod`, `tsx`, `vitest`, …)
- `npm run index` — rebuilds `data/index.json` from the OpenBelfry repos (default
  `/home/ivan/openbelfry`; override with `--repos-dir <path>` or `OPENBELFRY_REPOS_DIR`)
- `npm run build` — compiles `src/` to `dist/` (entry point: `dist/cli.js`)

Checks: `npm run typecheck && npm test`.

### HTTP transport

Default transport is stdio (used by MCP clients below). For Streamable HTTP:

```bash
node /home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js --http --port 3456
# MCP endpoint: http://127.0.0.1:3456/mcp
```

## MCP client configuration

`openbelfry-mcp setup [--client ...] [--write-config]` prints or writes these
for you (default domain `valleyofthecommons.com`; add `--belfry <domain>` only for self-hosted/local). Manual snippets (all run the built stdio server with
`node /home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js`):

### Claude Code

```bash
claude mcp add openbelfry -- node /home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js
```

Or `.mcp.json`:

```json
{
  "mcpServers": {
    "openbelfry": {
      "command": "node",
      "args": ["/home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js"]
    }
  }
}
```

### Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "openbelfry": {
      "command": "node",
      "args": ["/home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js"]
    }
  }
}
```

### Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.openbelfry]
command = "node"
args = ["/home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js"]
```

### VS Code

`.vscode/mcp.json` (the `servers` key is VS Code's MCP format; `--client vscode`
prints this and `--write-config` merges it into any existing servers):

```json
{
  "servers": {
    "openbelfry": {
      "type": "stdio",
      "command": "node",
      "args": ["/home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js"]
    }
  }
}
```

### OpenCode

`opencode.json`:

```json
{
  "mcp": {
    "openbelfry": {
      "type": "local",
      "command": ["node", "/home/ivan/openbelfry-dev-kit/openbelfry-mcp/dist/cli.js"],
      "enabled": true
    }
  }
}
```

## Tools (10)

| Tool | Auth | What it does |
| --- | --- | --- |
| `get_architecture` | None | Structured stack overview: services, subdomains, ports, signer/register model, E2EE format 3, NIP-98/NIP-46 auth. |
| `get_repo_map` | None | Compact map of key files/dirs for `server`, `chat`, `signer`, `onboarding`, `infra` (or all). |
| `get_auth_flow` | None | Exact Sign in with Belfry OAuth 2.0 + PKCE S256 spec and working Next.js/TypeScript snippet. |
| `get_api_endpoints` | None | Verified endpoint catalog (method, path, host, service, auth, purpose, source); optional filter. |
| `search_docs` | None | Local BM25 search over indexed OpenBelfry docs; compact excerpts (≤240 chars) only. |
| `get_feature_recipe` | None | Files to touch, checklist and test commands for `add-onboarding-endpoint`, `add-chat-tab`, `integrate-belfry-signin`, `export-csv`. |
| `connect_belfry` | None (checks session) | Returns `{authenticated: true, domain, pubkey, npub, mode, expiresAt}` when a valid session exists; otherwise returns structured setup instructions with `openbelfry-mcp setup` (default `valleyofthecommons.com`, optional `--belfry <domain>` for self-hosted/local) and the Belfry authorize endpoint URL (never blocks stdio). |
| `whoami` | Session | Authenticated member profile, NIP-05, membership, passes, and belfry discovery summary. |
| `check_pass` | Session | Active pass check for self (`/api/v1/me`) or another 64-hex pubkey (`/api/v1/whois` + guardrail fallback). |
| `export_data_csv` | Session | RFC 4180 CSV export of `summary`, `profile`, `passes`, or `sessions`. |

`whoami`, `check_pass` and `export_data_csv` are strictly fail-closed: no session, an expired
session, or missing credentials returns `isError: true` telling the caller to run
`openbelfry-mcp setup` — they never make an unauthenticated request.
`connect_belfry` is the non-blocking discovery/guidance tool for agents: call it first when
unauthenticated, then ask the user to run the printed setup command in a terminal.

## Refreshing the context index

`data/index.json` is generated by `scripts/build-index.ts` (runs `src/index/builder.ts`). Re-run it
whenever OpenBelfry repos change (docs, Caddyfile, endpoints, recipes):

```bash
npm run index
# or with a different checkout / output path:
npm run index -- --repos-dir /home/ivan/openbelfry --out data/index.json
# equivalent built CLI command:
node dist/cli.js build-index --repos-dir /home/ivan/openbelfry
```

It scans `server/docs`, `server/skills`, server/chat READMEs and contract docs into bounded
BM25 chunks, parses subdomains from `server/infra/proxy/Caddyfile`, and combines them with the
curated architecture, repo maps, endpoint catalog, and recipes. Output is deterministic (sorted
paths, no timestamps or secrets). Restart the MCP server after re-indexing; `search_docs` caches
the loaded index per process.

Environment overrides: `OPENBELFRY_DOMAIN` (default domain, overridden by `--belfry`),
`OPENBELFRY_ORIGIN` (discovery origin for local/mock testing), `OPENBELFRY_SESSION_PATH`,
`OPENBELFRY_INDEX_PATH`, `OPENBELFRY_REPOS_DIR`.
