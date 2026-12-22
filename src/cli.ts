#!/usr/bin/env node
/**
 * openbelfry-mcp CLI
 *
 *   openbelfry-mcp [serve] [--http] [--port 3456]   MCP server (stdio default, Streamable HTTP optional)
 *   openbelfry-mcp setup [--belfry <domain>] [--mode connect|oauth] [--client claude|cursor|codex|vscode|opencode|all|none]
 *                         [--write-config] [--silent] [--no-browser] [--port <n>] [--timeout <sec>]
 *   openbelfry-mcp login [--belfry <domain>] [--mode connect|oauth] [--silent] [--no-browser]
 *                         [--token T] [--pubkey HEX] [--bunker-url URL] [--nip98-secret HEX]
 *   openbelfry-mcp logout
 *   openbelfry-mcp status
 *   openbelfry-mcp build-index [--repos-dir /home/ivan/openbelfry]
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  type BelfrySession,
  clearSession,
  isExpired,
  loadSession,
  normalizeBelfryInput,
  resolveBelfryDomain,
  saveSession,
  sessionPath,
  setupCommand,
} from "./auth/session.js";
import {
  apiBaseFrom,
  computeAuthEndpoints,
  fetchDiscovery,
  runBrowserAuthFlow,
  type BrowserAuthFlowResult,
  type BrowserAuthMode,
} from "./auth/browserFlow.js";
import { buildIndex, DEFAULT_REPOS_DIR } from "./index/builder.js";
import { startHttpServer, startStdioServer } from "./server.js";
import { hexToNpub } from "./utils/nostr.js";

const HELP = `openbelfry-mcp — lightweight OpenBelfry MCP server

Usage:
  openbelfry-mcp [serve] [--http] [--port 3456]
      Start the MCP server. Default: stdio transport. --http serves Streamable HTTP at
      http://127.0.0.1:<port>/mcp (default port 3456).

  openbelfry-mcp setup [options]
      One-command browser sign-in + MCP client setup. Uses valleyofthecommons.com by default
      (override with --belfry for a self-hosted/local belfry, or OPENBELFRY_DOMAIN).
      Opens Belfry's normal sign-in page
      (/connect/authorize, no prompt=none), which reuses an existing browser session or asks
      you to sign in and shows the app approval UI. The callback redirect_uri
      (http://127.0.0.1:<port>/callback, default port 43123) must be approved once at
      https://belfry.<domain>/apps. If port 43123 is busy, an ephemeral port is used and
      logged to stderr.
      Options:
        --belfry <domain>      Optional override for a self-hosted/local belfry (or full
                               https:// URL for local testing). Default: valleyofthecommons.com
        --mode connect|oauth   connect = belfry.<domain>/connect/* (default);
                               oauth = apps.<domain>/api/oauth/* (Bearer + refresh)
        --client <name>        claude | cursor | codex | vscode | opencode | all | none (default: all)
        --write-config         Write client config files instead of only printing snippets
        --silent               Try prompt=none first (existing browser session only); on
                               login_required, 302 to the normal sign-in page
        --interactive          Accepted as an alias for the default flow (no-op)
        --no-browser           Do not launch a browser; print the authorize URL instead
        --port <n>             Local callback server port (default: 43123; 0 = ephemeral)
        --timeout <sec>        Overall sign-in timeout in seconds (default: 180)
        --client-id <id>       OAuth client_id (default: openbelfry-mcp)
        --nip05 <name@domain>  Optional NIP-05 address to record in the session

  openbelfry-mcp login [options]
      Same browser sign-in flow as setup, using the same default domain and optional --belfry
      override (normal /connect/authorize page by default; --silent
      opts into prompt=none; default callback port 43123; redirect_uri approved once at
      https://belfry.<domain>/apps) without MCP client config output. Also supports headless
      flags:
        --token <token>        OAuth access token (or any bearer token)
        --pubkey <hex>         64-hex Nostr pubkey
        --bunker-url <url>     NIP-46 bunker:// URL
        --nip98-secret <hex>   Optional 32-byte secret key for NIP-98 API requests
        --expires-at <iso>     Optional ISO expiry timestamp for headless sessions

  openbelfry-mcp logout
      Revoke the OAuth token when present (best effort) and remove the local session file.

  openbelfry-mcp status
      Print the current auth state (domain, pubkey/npub, mode, expiry) without secrets.

  openbelfry-mcp build-index [--repos-dir <path>] [--out <file>]
      Refresh data/index.json from the OpenBelfry repositories (default ${DEFAULT_REPOS_DIR}).

Environment:
  OPENBELFRY_DOMAIN         Override the default Belfry domain (valleyofthecommons.com)
  OPENBELFRY_ORIGIN         Override the origin used for discovery (local/mock testing)
  OPENBELFRY_SESSION_PATH   Override the session file path
  OPENBELFRY_INDEX_PATH     Override data/index.json path
  OPENBELFRY_REPOS_DIR      Default repos directory for build-index
`;

function parsePortArg(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  const port = Number.parseInt(String(value), 10);
  if (!Number.isFinite(port) || port < 0 || port > 65535) {
    throw new Error("--port must be a valid TCP port (0 = ephemeral)");
  }
  return port;
}

function parseTimeoutMs(value: unknown): number {
  if (value === undefined) return 180_000;
  const seconds = Number.parseFloat(String(value));
  if (!Number.isFinite(seconds) || seconds <= 0) {
    throw new Error("--timeout must be a positive number of seconds");
  }
  return Math.round(seconds * 1000);
}

function parseMode(value: unknown): BrowserAuthMode {
  const modeRaw = (value as string | undefined) ?? "connect";
  if (modeRaw !== "connect" && modeRaw !== "oauth") {
    throw new Error('--mode must be "connect" or "oauth"');
  }
  return modeRaw;
}

function printSessionSummary(session: BelfrySession, action: string): void {
  console.log(`${action} ${session.domain} (${session.mode})`);
  if (session.pubkey) console.log(`  pubkey: ${session.pubkey}`);
  if (session.npub) console.log(`  npub:   ${session.npub}`);
  if (session.nip05) console.log(`  nip05:  ${session.nip05}`);
  if (session.expiresAt) console.log(`  expires: ${session.expiresAt}`);
  console.log(`  session file: ${sessionPath()}`);
}

async function runCliBrowserAuth(
  values: Record<string, string | boolean | undefined>,
  domain: string,
  origin: string,
): Promise<BrowserAuthFlowResult> {
  const mode = parseMode(values.mode);
  const port = parsePortArg(values.port);
  const timeoutMs = parseTimeoutMs(values.timeout);
  const clientId = (values["client-id"] as string | undefined) || "openbelfry-mcp";
  const nip05 = values.nip05 as string | undefined;
  const noBrowser = Boolean(values["no-browser"] || values["no-open"]);
  return runBrowserAuthFlow({
    domain,
    belfryOrigin: origin,
    mode,
    clientId,
    port,
    timeoutMs,
    silent: Boolean(values.silent),
    interactive: Boolean(values.interactive),
    noBrowser,
    nip05,
    onStatus: (message) => console.log(message),
  });
}

function printSignInCredentials(session: BelfrySession): void {
  if (session.mode === "connect" && session.bunkerUrl) {
    console.log("  Credential: bunker URL saved (not printed).");
  }
  if (session.mode === "oauth" && session.accessToken) {
    console.log("  Credential: OAuth Bearer token saved (not printed).");
  }
}

// ── MCP client config (setup) ─────────────────────────────────────────────────────────────
type McpClientName = "claude" | "cursor" | "codex" | "vscode" | "opencode";
const ALL_CLIENTS: readonly McpClientName[] = ["claude", "cursor", "codex", "vscode", "opencode"];

function isMcpClientName(value: string): value is McpClientName {
  return (ALL_CLIENTS as readonly string[]).includes(value);
}

function cliEntryPath(): string {
  const self = fileURLToPath(import.meta.url);
  // When running from src via tsx, point configs at the built dist entry instead.
  if (self.endsWith(".ts")) return resolve(dirname(self), "..", "dist", "cli.js");
  return self;
}

function homeDir(): string {
  return process.env.HOME?.trim() || homedir();
}

function clientConfigPath(client: McpClientName): string {
  switch (client) {
    case "claude":
      return join(process.cwd(), ".mcp.json");
    case "cursor":
      return join(process.cwd(), ".cursor", "mcp.json");
    case "codex":
      return join(homeDir(), ".codex", "config.toml");
    case "vscode":
      return join(process.cwd(), ".vscode", "mcp.json");
    case "opencode":
      return join(process.cwd(), "opencode.json");
  }
}

function mcpServersJson(entry: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        openbelfry: {
          command: "node",
          args: [entry],
        },
      },
    },
    null,
    2,
  );
}

function vscodeJson(entry: string): string {
  return JSON.stringify(
    {
      servers: {
        openbelfry: {
          type: "stdio",
          command: "node",
          args: [entry],
        },
      },
    },
    null,
    2,
  );
}

function opencodeJson(entry: string): string {
  return JSON.stringify(
    {
      mcp: {
        openbelfry: {
          type: "local",
          command: ["node", entry],
          enabled: true,
        },
      },
    },
    null,
    2,
  );
}

function tomlString(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function codexToml(entry: string): string {
  return `[mcp_servers.openbelfry]\ncommand = "node"\nargs = [${tomlString(entry)}]\n`;
}

function printClientConfig(client: McpClientName, entry: string): void {
  const path = clientConfigPath(client);
  switch (client) {
    case "claude":
      console.log(`# Claude Code (${path})`);
      console.log(`claude mcp add openbelfry -- node ${entry}`);
      console.log("");
      console.log(mcpServersJson(entry));
      break;
    case "cursor":
      console.log(`# Cursor (${path})`);
      console.log(mcpServersJson(entry));
      break;
    case "codex":
      console.log(`# Codex (${path})`);
      console.log(codexToml(entry).trimEnd());
      break;
    case "vscode":
      console.log(`# VS Code (${path})`);
      console.log(vscodeJson(entry));
      break;
    case "opencode":
      console.log(`# OpenCode (${path})`);
      console.log(opencodeJson(entry));
      break;
  }
  console.log("");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readJsonConfig(file: string): Record<string, unknown> {
  if (!existsSync(file)) return {};
  const text = readFileSync(file, "utf8");
  if (!text.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`Existing config ${file} is not valid JSON; refusing to overwrite.`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Existing config ${file} is not a JSON object; refusing to overwrite.`);
  }
  return parsed;
}

function writeJsonConfig(file: string, update: (obj: Record<string, unknown>) => void): void {
  mkdirSync(dirname(file), { recursive: true });
  const obj = readJsonConfig(file);
  update(obj);
  writeFileSync(file, JSON.stringify(obj, null, 2) + "\n");
}

function writeCodexConfig(file: string, entry: string): void {
  const existing = existsSync(file) ? readFileSync(file, "utf8") : "";
  const out: string[] = [];
  let skipping = false;
  for (const line of existing.split(/\r?\n/)) {
    if (/^\s*\[/.test(line)) {
      const heading = line.trim();
      if (heading === "[mcp_servers.openbelfry]") {
        skipping = true;
        continue;
      }
      skipping = false;
    }
    if (!skipping) out.push(line);
  }
  const head = out.join("\n").trimEnd();
  const next = (head ? head + "\n\n" : "") + codexToml(entry);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, next);
}

function writeClientConfig(client: McpClientName, entry: string): string {
  const file = clientConfigPath(client);
  if (client === "claude" || client === "cursor") {
    writeJsonConfig(file, (obj) => {
      const servers = isPlainObject(obj.mcpServers) ? { ...obj.mcpServers } : {};
      servers.openbelfry = { command: "node", args: [entry] };
      obj.mcpServers = servers;
    });
    return file;
  }
  if (client === "vscode") {
    writeJsonConfig(file, (obj) => {
      const servers = isPlainObject(obj.servers) ? { ...obj.servers } : {};
      servers.openbelfry = { type: "stdio", command: "node", args: [entry] };
      obj.servers = servers;
    });
    return file;
  }
  if (client === "opencode") {
    writeJsonConfig(file, (obj) => {
      const mcp = isPlainObject(obj.mcp) ? { ...obj.mcp } : {};
      mcp.openbelfry = { type: "local", command: ["node", entry], enabled: true };
      obj.mcp = mcp;
    });
    return file;
  }
  writeCodexConfig(file, entry);
  return file;
}

function parseClients(value: unknown): McpClientName[] {
  const raw = ((value as string | undefined) ?? "all").trim().toLowerCase();
  if (raw === "all") return [...ALL_CLIENTS];
  if (raw === "none") return [];
  if (!isMcpClientName(raw)) {
    throw new Error(
      "--client must be one of: claude, cursor, codex, vscode, opencode, all, none",
    );
  }
  return [raw];
}

function originOverride(): string | undefined {
  const override = process.env.OPENBELFRY_ORIGIN?.trim();
  return override ? override.replace(/\/+$/, "") : undefined;
}

async function cmdSetup(values: Record<string, string | boolean | undefined>): Promise<void> {
  const belfryArg = resolveBelfryDomain(values.belfry as string | undefined);
  const { domain, origin } = normalizeBelfryInput(belfryArg);
  const effectiveOrigin = originOverride() ?? origin;
  const clients = parseClients(values.client);
  const result = await runCliBrowserAuth(values, domain, effectiveOrigin);
  const session = result.session;
  printSessionSummary(session, "Signed in to");
  printSignInCredentials(session);

  if (clients.length === 0) {
    console.log("No MCP client config requested (--client none).");
    return;
  }
  const entry = cliEntryPath();
  if (values["write-config"]) {
    for (const client of clients) {
      const file = writeClientConfig(client, entry);
      console.log(`Wrote ${client} MCP config: ${file}`);
      if (client === "claude") {
        console.log(`  Or add via CLI: claude mcp add openbelfry -- node ${entry}`);
      }
    }
    return;
  }
  console.log("");
  console.log("MCP client configuration (paste into the file shown, or re-run with --write-config):");
  console.log("");
  for (const client of clients) {
    printClientConfig(client, entry);
  }
}

async function cmdLogin(values: Record<string, string | boolean | undefined>): Promise<void> {
  const belfryArg = resolveBelfryDomain(values.belfry as string | undefined);
  const { domain, origin: normalizedOrigin } = normalizeBelfryInput(belfryArg);
  const origin = originOverride() ?? normalizedOrigin;
  const discovery = await fetchDiscovery(origin);
  const apiBaseUrl = apiBaseFrom(origin, domain, discovery);
  const clientId = (values["client-id"] as string | undefined) || "openbelfry-mcp";
  const headlessToken = values.token as string | undefined;
  const headlessPubkeyRaw = values.pubkey as string | undefined;
  const headlessBunker = values["bunker-url"] as string | undefined;
  const nip98SecretKey = values["nip98-secret"] as string | undefined;
  const nip05 = values.nip05 as string | undefined;

  if (headlessToken || headlessPubkeyRaw || headlessBunker) {
    let pubkey = headlessPubkeyRaw?.trim().toLowerCase();
    if (pubkey && !/^[0-9a-f]{64}$/.test(pubkey)) {
      throw new Error("--pubkey must be 64 hex characters");
    }
    if (nip98SecretKey && !/^[0-9a-fA-F]{64}$/.test(nip98SecretKey.trim())) {
      throw new Error("--nip98-secret must be a 32-byte hex secret key (64 hex chars)");
    }
    if (headlessToken && !pubkey) {
      // Best effort: resolve the pubkey with POST /api/nostr get_public_key (Real: apps.<domain>/api/nostr).
      try {
        const res = await fetch(`${apiBaseUrl}/nostr`, {
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            Authorization: `Bearer ${headlessToken}`,
          },
          body: JSON.stringify({ method: "get_public_key", params: [] }),
        });
        if (res.ok) {
          const data = (await res.json()) as { result?: unknown };
          if (typeof data.result === "string" && /^[0-9a-f]{64}$/i.test(data.result)) {
            pubkey = data.result.toLowerCase();
          }
        }
      } catch {
        // Offline/headless setup still saves what the user gave us.
      }
    }
    const endpoints = computeAuthEndpoints(origin, domain, discovery, "connect");
    const session: BelfrySession = {
      version: 1,
      domain,
      belfryOrigin: origin,
      apiBaseUrl,
      mode: "headless",
      createdAt: new Date().toISOString(),
      clientId,
      pubkey,
      npub: pubkey ? hexToNpub(pubkey) ?? undefined : undefined,
      nip05,
      bunkerUrl: headlessBunker,
      accessToken: headlessToken,
      tokenType: headlessToken ? "Bearer" : undefined,
      expiresAt: typeof values["expires-at"] === "string" ? values["expires-at"] : undefined,
      nip98SecretKey: nip98SecretKey?.trim(),
      authorizeUrl: endpoints.authorizeUrl,
      tokenUrl: endpoints.tokenUrl,
      revokeUrl: endpoints.revokeUrl,
      logoutUrl: endpoints.logoutUrl,
    };
    saveSession(session);
    printSessionSummary(session, "Saved headless session for");
    return;
  }

  const result = await runCliBrowserAuth(values, domain, origin);
  printSessionSummary(result.session, "Signed in to");
  printSignInCredentials(result.session);
}

async function cmdLogout(): Promise<void> {
  let session: BelfrySession | null = null;
  try {
    session = loadSession();
  } catch {
    session = null;
  }
  const file = sessionPath();
  if (!session) {
    clearSession();
    console.log(`Not signed in (removed ${file} if it existed).`);
    return;
  }
  const token = session.accessToken || session.refreshToken;
  if (token && session.revokeUrl) {
    try {
      const res = await fetch(session.revokeUrl, {
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      if (res.ok) {
        console.log("Token revoked at the belfry.");
      } else {
        console.error(`Token revoke returned HTTP ${res.status}; removing local session anyway.`);
      }
    } catch (error) {
      console.error(`Could not reach revoke endpoint (${(error as Error).message}); removing local session anyway.`);
    }
  } else if (session.bunkerUrl) {
    console.log(
      "Bunker session: no bearer token to revoke. Remove the connection on the belfry account page if needed.",
    );
  }
  clearSession();
  console.log(`Removed local session: ${file}`);
}

function cmdStatus(): void {
  const file = sessionPath();
  let session: BelfrySession | null = null;
  try {
    session = loadSession();
  } catch (error) {
    console.log(`Signed in: no (invalid session file: ${(error as Error).message})`);
    console.log(`Session file: ${file}`);
    return;
  }
  if (!session) {
    console.log("Signed in: no");
    console.log(`Session file: ${file} (not found)`);
    console.log(`Run: ${setupCommand()}`);
    return;
  }
  const expired = isExpired(session);
  console.log(`Signed in: ${expired ? "no (expired)" : "yes"}`);
  console.log(`Domain: ${session.domain}`);
  console.log(`Mode: ${session.mode}`);
  console.log(`Belfry origin: ${session.belfryOrigin}`);
  console.log(`API base: ${session.apiBaseUrl}`);
  console.log(`Pubkey: ${session.pubkey ?? "(unknown)"}`);
  console.log(`Npub: ${session.npub ?? "(unknown)"}`);
  if (session.nip05) console.log(`NIP-05: ${session.nip05}`);
  console.log(`Expires: ${session.expiresAt ?? "(no known expiry)"}${expired ? " [EXPIRED]" : ""}`);
  console.log(
    `Credentials present: accessToken=${Boolean(session.accessToken)}, refreshToken=${Boolean(session.refreshToken)}, bunkerUrl=${Boolean(session.bunkerUrl)}, nip98SecretKey=${Boolean(session.nip98SecretKey)}`,
  );
  console.log(`Session file: ${file}`);
  if (expired) console.log(`Run: ${setupCommand(session.domain)}`);
}

function cmdBuildIndex(values: Record<string, string | boolean | undefined>): void {
  const reposDir =
    (values["repos-dir"] as string | undefined) ??
    process.env.OPENBELFRY_REPOS_DIR ??
    DEFAULT_REPOS_DIR;
  const outPath = values.out as string | undefined;
  const stats = buildIndex({ reposDir, outPath });
  const kb = (stats.bytes / 1024).toFixed(1);
  console.log(
    `Built ${stats.outPath}: ${stats.filesIndexed} docs files, ${stats.chunks} chunks, ` +
      `${stats.endpoints} endpoints, ${stats.subdomains} subdomains, ${kb} KB`,
  );
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      http: { type: "boolean" },
      port: { type: "string" },
      belfry: { type: "string" },
      "client-id": { type: "string" },
      client: { type: "string" },
      "write-config": { type: "boolean" },
      silent: { type: "boolean" },
      interactive: { type: "boolean" },
      "no-browser": { type: "boolean" },
      timeout: { type: "string" },
      mode: { type: "string" },
      token: { type: "string" },
      pubkey: { type: "string" },
      "bunker-url": { type: "string" },
      "nip98-secret": { type: "string" },
      "secret-key": { type: "string" },
      nip05: { type: "string" },
      "expires-at": { type: "string" },
      "no-open": { type: "boolean" },
      "repos-dir": { type: "string" },
      out: { type: "string" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values["secret-key"] && !values["nip98-secret"]) {
    values["nip98-secret"] = values["secret-key"] as string;
  }
  const command = positionals[0] ?? "serve";
  if (values.help || command === "help") {
    console.log(HELP);
    return;
  }
  if (command === "serve") {
    if (values.http) {
      const port = values.port ? Number.parseInt(String(values.port), 10) : 3456;
      if (!Number.isFinite(port) || port < 0 || port > 65535) {
        throw new Error("--port must be a valid TCP port");
      }
      const running = await startHttpServer({ port, host: "127.0.0.1" });
      console.error(`openbelfry-mcp Streamable HTTP server listening on ${running.url}`);
      await new Promise<void>((resolve) => {
        const stop = () => {
          void running.close().then(resolve);
        };
        process.once("SIGINT", stop);
        process.once("SIGTERM", stop);
      });
      return;
    }
    await startStdioServer();
    return;
  }
  if (command === "setup") {
    await cmdSetup(values);
    return;
  }
  if (command === "login") {
    await cmdLogin(values);
    return;
  }
  if (command === "logout") {
    await cmdLogout();
    return;
  }
  if (command === "status") {
    cmdStatus();
    return;
  }
  if (command === "build-index") {
    cmdBuildIndex(values);
    return;
  }
  throw new Error(`Unknown command "${command}". Run: openbelfry-mcp --help`);
}

main().catch((error) => {
  console.error((error as Error).message);
  process.exitCode = 1;
});
