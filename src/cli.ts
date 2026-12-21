#!/usr/bin/env node
/**
 * openbelfry-mcp CLI
 *
 *   openbelfry-mcp [serve] [--http] [--port 3456]   MCP server (stdio default, Streamable HTTP optional)
 *   openbelfry-mcp login --belfry <domain> [--mode connect|oauth] [--client-id ...] [--port ...]
 *                         [--token T] [--pubkey HEX] [--bunker-url URL] [--nip98-secret HEX]
 *   openbelfry-mcp logout
 *   openbelfry-mcp status
 *   openbelfry-mcp build-index [--repos-dir /home/ivan/openbelfry]
 */
import { spawn } from "node:child_process";
import { createServer, type Server } from "node:http";
import { parseArgs } from "node:util";
import {
  type AuthMode,
  type BelfrySession,
  clearSession,
  generateCodeChallenge,
  generateCodeVerifier,
  generateState,
  loadSession,
  normalizeBelfryInput,
  saveSession,
  sessionPath,
  isExpired,
  loginCommand,
} from "./auth/session.js";
import type { BelfryDiscovery } from "./auth/belfryClient.js";
import { buildIndex, DEFAULT_REPOS_DIR } from "./index/builder.js";
import { startHttpServer, startStdioServer } from "./server.js";
import { hexToNpub } from "./utils/nostr.js";

const HELP = `openbelfry-mcp — lightweight OpenBelfry MCP server

Usage:
  openbelfry-mcp [serve] [--http] [--port 3456]
      Start the MCP server. Default: stdio transport. --http serves Streamable HTTP at
      http://127.0.0.1:<port>/mcp (default port 3456).

  openbelfry-mcp login --belfry <domain> [options]
      Sign in with Belfry (OAuth 2.0 + PKCE S256) and save ~/.config/openbelfry-mcp/session.json.
      Options:
        --belfry <domain>      Belfry domain (or full https:// URL for local testing) [required]
        --mode connect|oauth   connect = belfry.<domain>/connect/token (default);
                               oauth = apps.<domain>/api/oauth/token (Bearer + refresh)
        --client-id <id>       OAuth client_id (default: openbelfry-mcp)
        --port <n>             Local callback server port (default: ephemeral)
        --no-open              Do not try to open the browser; print the authorize URL only
        --nip05 <name@domain>  Optional NIP-05 address to record in the session
        Headless (no browser):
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
  OPENBELFRY_SESSION_PATH   Override the session file path
  OPENBELFRY_INDEX_PATH     Override data/index.json path
  OPENBELFRY_REPOS_DIR      Default repos directory for build-index
`;

function isLocalOrigin(origin: string): boolean {
  return /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/i.test(origin);
}

function apiBaseFrom(origin: string, domain: string, discovery: BelfryDiscovery | null): string {
  const base = discovery?.api?.base;
  if (typeof base === "string" && base) return base.replace(/\/+$/, "");
  return isLocalOrigin(origin)
    ? `${origin.replace(/\/+$/, "")}/api/v1`
    : `https://belfry.${domain}/api/v1`;
}

interface AuthEndpoints {
  authorizeUrl: string;
  tokenUrl: string;
  revokeUrl: string;
  logoutUrl: string;
}

function computeAuthEndpoints(
  origin: string,
  domain: string,
  discovery: BelfryDiscovery | null,
  mode: "connect" | "oauth",
): AuthEndpoints {
  const consoleBase = (
    (typeof discovery?.console === "string" && discovery.console) ||
    (isLocalOrigin(origin) ? origin : `https://belfry.${domain}`)
  ).replace(/\/+$/, "");
  const connect = discovery?.sign_in?.connect;
  const connectAuthorize =
    (typeof connect?.authorize === "string" && connect.authorize) ||
    `${consoleBase}/connect/authorize`;
  const connectBase = connectAuthorize.replace(/\/authorize\/?$/, "");
  const connectToken = (typeof connect?.token === "string" && connect.token) || `${connectBase}/token`;
  const connectLogout =
    (typeof connect?.logout === "string" && connect.logout) || `${connectBase}/logout`;
  if (mode === "oauth") {
    const appsOrigin = (
      (typeof discovery?.sign_in?.keycast === "string" && discovery.sign_in.keycast) ||
      (isLocalOrigin(origin) ? origin : `https://apps.${domain}`)
    ).replace(/\/+$/, "");
    return {
      authorizeUrl: `${appsOrigin}/api/oauth/authorize`,
      tokenUrl: `${appsOrigin}/api/oauth/token`,
      revokeUrl: `${appsOrigin}/api/oauth/revoke`,
      logoutUrl: `${appsOrigin}/api/auth/oidc/logout`,
    };
  }
  return {
    authorizeUrl: connectAuthorize,
    tokenUrl: connectToken,
    revokeUrl: `${connectBase}/revoke`,
    logoutUrl: connectLogout,
  };
}

async function fetchDiscovery(origin: string): Promise<BelfryDiscovery | null> {
  try {
    const res = await fetch(`${origin.replace(/\/+$/, "")}/.well-known/belfry.json`, {
      headers: { Accept: "application/json" },
    });
    if (!res.ok) return null;
    const data = (await res.json()) as unknown;
    return typeof data === "object" && data !== null ? (data as BelfryDiscovery) : null;
  } catch {
    return null;
  }
}

function openBrowser(url: string): void {
  const platform = process.platform;
  let cmd: string;
  let args: string[];
  if (platform === "darwin") {
    cmd = "open";
    args = [url];
  } else if (platform === "win32") {
    cmd = "cmd";
    args = ["/c", "start", "", url];
  } else {
    cmd = "xdg-open";
    args = [url];
  }
  try {
    const child = spawn(cmd, args, { detached: true, stdio: "ignore" });
    child.on("error", () => undefined);
    child.unref();
  } catch {
    // Headless environments: the URL was printed; continue.
  }
}

interface CallbackHandle {
  redirectUri: string;
  code: Promise<string>;
  close: () => Promise<void>;
}

async function startCallbackServer(requestedPort: number, expectedState: string): Promise<CallbackHandle> {
  let resolveCode!: (code: string) => void;
  let rejectCode!: (error: Error) => void;
  let settled = false;
  const codePromise = new Promise<string>((resolve, reject) => {
    resolveCode = (code) => {
      if (settled) return;
      settled = true;
      resolve(code);
    };
    rejectCode = (error) => {
      if (settled) return;
      settled = true;
      reject(error);
    };
  });
  const server: Server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const reply = (status: number, message: string) => {
      res.writeHead(status, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!doctype html><meta charset="utf-8"><title>openbelfry-mcp</title><p>${message}</p>`);
    };
    if (url.pathname !== "/callback") {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("Not found");
      return;
    }
    const error = url.searchParams.get("error");
    const errorDescription = url.searchParams.get("error_description");
    if (error) {
      reply(400, "Sign-in was cancelled or failed. You can close this tab.");
      rejectCode(new Error(`Sign-in failed: ${error}${errorDescription ? ` (${errorDescription})` : ""}`));
      return;
    }
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code) {
      reply(400, "Missing authorization code.");
      rejectCode(new Error("The callback did not include an authorization code."));
      return;
    }
    if (state !== expectedState) {
      reply(400, "State mismatch.");
      rejectCode(new Error("OAuth state mismatch; aborting."));
      return;
    }
    reply(200, "Signed in to Belfry. You can close this tab and return to the terminal.");
    resolveCode(code);
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(requestedPort, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : requestedPort;
  return {
    redirectUri: `http://127.0.0.1:${port}/callback`,
    code: codePromise,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
}

function printSessionSummary(session: BelfrySession, action: string): void {
  console.log(`${action} ${session.domain} (${session.mode})`);
  if (session.pubkey) console.log(`  pubkey: ${session.pubkey}`);
  if (session.npub) console.log(`  npub:   ${session.npub}`);
  if (session.nip05) console.log(`  nip05:  ${session.nip05}`);
  if (session.expiresAt) console.log(`  expires: ${session.expiresAt}`);
  console.log(`  session file: ${sessionPath()}`);
}

async function cmdLogin(values: Record<string, string | boolean | undefined>): Promise<void> {
  const belfryArg = (values.belfry as string | undefined) ?? process.env.OPENBELFRY_DOMAIN;
  if (!belfryArg) {
    throw new Error("login requires --belfry <domain>");
  }
  const { domain, origin } = normalizeBelfryInput(belfryArg);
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

  const modeRaw = (values.mode as string | undefined) ?? "connect";
  if (modeRaw !== "connect" && modeRaw !== "oauth") {
    throw new Error('--mode must be "connect" or "oauth"');
  }
  const mode: Exclude<AuthMode, "headless"> = modeRaw;
  const endpoints = computeAuthEndpoints(origin, domain, discovery, mode);
  const requestedPort = values.port ? Number.parseInt(String(values.port), 10) : 0;
  if (!Number.isFinite(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
    throw new Error("--port must be a valid TCP port (0 = ephemeral)");
  }
  const verifier = generateCodeVerifier();
  const challenge = generateCodeChallenge(verifier);
  const state = generateState();
  const callback = await startCallbackServer(requestedPort, state);

  const authUrl = new URL(endpoints.authorizeUrl);
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", callback.redirectUri);
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("scope", "policy:belfry-event");

  console.log(`Sign in to ${domain} (${mode}) with PKCE S256.`);
  console.log(`Open this URL in a browser:\n${authUrl.toString()}\n`);
  console.log(`Waiting for the callback on ${callback.redirectUri} ...`);
  if (!values["no-open"]) openBrowser(authUrl.toString());

  let timer: NodeJS.Timeout | undefined;
  let code: string;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error("Timed out waiting for the sign-in callback (5 minutes).")),
        5 * 60 * 1000,
      );
      timer.unref?.();
    });
    code = await Promise.race([callback.code, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
    await callback.close();
  }

  const tokenRes = await fetch(endpoints.tokenUrl, {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code",
      code,
      client_id: clientId,
      redirect_uri: callback.redirectUri,
      code_verifier: verifier,
    }),
  });
  const body = (await tokenRes.json().catch(() => ({}))) as Record<string, unknown>;
  if (!tokenRes.ok) {
    const detail =
      (typeof body.error_description === "string" && body.error_description) ||
      (typeof body.message === "string" && body.message) ||
      (typeof body.error === "string" && body.error) ||
      `${tokenRes.status} ${tokenRes.statusText}`;
    throw new Error(`Token exchange failed: ${detail}`);
  }
  const responsePubkey =
    typeof body.pubkey === "string" && body.pubkey
      ? body.pubkey.toLowerCase()
      : undefined;
  const expiresIn = typeof body.expires_in === "number" ? body.expires_in : undefined;
  const session: BelfrySession = {
    version: 1,
    domain,
    belfryOrigin: origin,
    apiBaseUrl,
    mode,
    createdAt: new Date().toISOString(),
    clientId,
    pubkey: responsePubkey,
    npub:
      typeof body.npub === "string" && body.npub
        ? body.npub
        : responsePubkey
          ? hexToNpub(responsePubkey) ?? undefined
          : undefined,
    nip05,
    bunkerUrl: typeof body.bunker_url === "string" ? body.bunker_url : undefined,
    tokenType: typeof body.token_type === "string" ? body.token_type : undefined,
    scope: typeof body.scope === "string" ? body.scope : undefined,
    accessToken: typeof body.access_token === "string" ? body.access_token : undefined,
    refreshToken: typeof body.refresh_token === "string" ? body.refresh_token : undefined,
    expiresAt: expiresIn ? new Date(Date.now() + expiresIn * 1000).toISOString() : undefined,
    authorizeUrl: endpoints.authorizeUrl,
    tokenUrl: endpoints.tokenUrl,
    revokeUrl: endpoints.revokeUrl,
    logoutUrl: endpoints.logoutUrl,
  };
  saveSession(session);
  printSessionSummary(session, "Signed in to");
  if (mode === "connect" && session.bunkerUrl) {
    console.log("  Credential: bunker URL saved (not printed).");
  }
  if (mode === "oauth" && session.accessToken) {
    console.log("  Credential: OAuth Bearer token saved (not printed).");
  }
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
    console.log(`Run: ${loginCommand()}`);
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
  if (expired) console.log(`Run: ${loginCommand(session.domain)}`);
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
