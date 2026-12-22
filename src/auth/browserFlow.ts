/**
 * Reusable browser-based Belfry Sign-In flow shared by `openbelfry-mcp setup` and
 * `openbelfry-mcp login`.
 *
 * Grounded in OpenBelfry's connect.py:
 * - Discovery: GET https://<domain>/.well-known/belfry.json (sign_in.connect fields).
 * - Default: open the normal /connect/authorize page WITHOUT `prompt=none`. connect.py already
 *   handles an existing browser session (known_member) or asks the user to sign in, and shows
 *   the approval/request UI for unapproved redirect URIs. (Using `prompt=none` returns HTTP 403
 *   when the app/redirect_uri has not been approved yet.)
 * - Opt-in `silent`: authorize with `prompt=none` first (silent reuse of an existing Belfry
 *   browser session). If the browser is not signed in, connect.py redirects the callback with
 *   `error=login_required&state=...`; we then immediately 302 the browser to the same
 *   authorize endpoint WITHOUT `prompt=none` and with a fresh PKCE pair + state.
 * - Callback: validate state strictly (constant time) before anything else; exchange the
 *   code + verifier at /connect/token (or /api/oauth/token); save the 0600 session file;
 *   serve a self-contained HTML confirmation page.
 * - Callback server: deterministic port 43123 by default (redirect_uri
 *   http://127.0.0.1:43123/callback, approved once at https://belfry.<domain>/apps), overridable
 *   with `port`. If the default/requested port is busy (EADDRINUSE), fall back to an ephemeral
 *   port and log the bound redirect_uri + approval note to stderr.
 */
import { spawn } from "node:child_process";
import { timingSafeEqual } from "node:crypto";
import { createServer, type Server, type ServerResponse } from "node:http";
import { hexToNpub } from "../utils/nostr.js";
import type { BelfryDiscovery, FetchLike } from "./belfryClient.js";
import {
  type BelfrySession,
  generateCodeChallenge,
  generateCodeVerifier,
  generateState,
  saveSession,
} from "./session.js";

export type BrowserAuthMode = "connect" | "oauth";

export interface AuthEndpoints {
  authorizeUrl: string;
  tokenUrl: string;
  revokeUrl: string;
  logoutUrl: string;
}

export type BrowserAuthErrorCode =
  | "state_mismatch"
  | "oauth_error"
  | "login_required"
  | "timeout"
  | "token_exchange_failed"
  | "missing_code"
  | "settle_failed";

export class BrowserAuthError extends Error {
  readonly code: BrowserAuthErrorCode;
  readonly status: number | null;
  readonly interactiveAuthorizeUrl: string | undefined;

  constructor(
    message: string,
    code: BrowserAuthErrorCode,
    opts: { status?: number | null; interactiveAuthorizeUrl?: string } = {},
  ) {
    super(message);
    this.name = "BrowserAuthError";
    this.code = code;
    this.status = opts.status ?? null;
    this.interactiveAuthorizeUrl = opts.interactiveAuthorizeUrl;
  }
}

export interface BrowserAuthFlowOptions {
  /** Belfry apex domain, e.g. "example.org". */
  domain: string;
  /** Override the origin used for discovery/session (local/mock testing). */
  belfryOrigin?: string;
  /** Override the apps origin for oauth mode (local/mock testing). */
  appsOrigin?: string;
  /** Override the full discovery URL (local/mock testing). */
  discoveryUrl?: string;
  /** connect = belfry.<domain>/connect/* (default); oauth = apps.<domain>/api/oauth/*. */
  mode?: BrowserAuthMode;
  clientId?: string;
  /** Local callback port (default 43123; 0 = ephemeral). */
  port?: number;
  /** Overall timeout in ms (default 180000). */
  timeoutMs?: number;
  /** Opt-in silent flow: try `prompt=none` first, then 302 to interactive on login_required. */
  silent?: boolean;
  /** Accepted for backwards compatibility; the default flow is already interactive. */
  interactive?: boolean;
  /** Do not open a browser; print the authorize URL instead. */
  noBrowser?: boolean;
  nip05?: string;
  /** Test hook: receives the authorize URL instead of launching a browser. */
  onAuthorizeUrl?: (url: string, phase: "silent" | "interactive") => void | Promise<void>;
  /** Optional status logger (CLI prints these lines). */
  onStatus?: (message: string) => void;
  fetchImpl?: FetchLike;
}

export interface BrowserAuthFlowResult {
  session: BelfrySession;
  sessionFile: string;
  /** Which authorize leg produced the code. */
  flow: "silent" | "interactive";
  authorizeUrl: string;
  interactiveAuthorizeUrl: string;
  redirectUri: string;
  discovery: BelfryDiscovery | null;
}

export function isLocalOrigin(origin: string): boolean {
  return /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/i.test(origin);
}

export function apiBaseFrom(
  origin: string,
  domain: string,
  discovery: BelfryDiscovery | null,
): string {
  const base = discovery?.api?.base;
  if (typeof base === "string" && base) return base.replace(/\/+$/, "");
  return isLocalOrigin(origin)
    ? `${origin.replace(/\/+$/, "")}/api/v1`
    : `https://belfry.${domain}/api/v1`;
}

export function computeAuthEndpoints(
  origin: string,
  domain: string,
  discovery: BelfryDiscovery | null,
  mode: BrowserAuthMode,
  appsOriginOverride?: string,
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
      appsOriginOverride ||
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

async function fetchDiscoveryUrl(
  url: string,
  fetchImpl: FetchLike = fetch,
): Promise<BelfryDiscovery | null> {
  try {
    const res = await fetchImpl(url, { headers: { Accept: "application/json" } });
    if (!res.ok) return null;
    const data = (await res.json()) as unknown;
    return typeof data === "object" && data !== null ? (data as BelfryDiscovery) : null;
  } catch {
    return null;
  }
}

export async function fetchDiscovery(
  origin: string,
  fetchImpl: FetchLike = fetch,
): Promise<BelfryDiscovery | null> {
  return fetchDiscoveryUrl(`${origin.replace(/\/+$/, "")}/.well-known/belfry.json`, fetchImpl);
}

/** Open a URL in the system browser (best effort, detached). */
export function openBrowser(url: string): void {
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

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const PAGE_STYLE = `
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:#f6f7f9;color:#14161a;padding:24px}
main{max-width:620px;width:100%;background:#fff;border:1px solid #e3e6eb;border-radius:14px;padding:32px;box-shadow:0 8px 30px rgba(0,0,0,.06)}
h1{margin:0 0 12px;font-size:22px;line-height:1.25}
p{margin:0 0 14px;font-size:15px;line-height:1.55}
.ok{color:#0a7a3d}
.bad{color:#b42318}
code,.url{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
.url{background:#f2f4f7;border:1px solid #e3e6eb;border-radius:8px;padding:10px 12px}
a{color:#0b5fff}
.note{font-size:13px;color:#5b6472}
@media (prefers-color-scheme:dark){
  body{background:#0f1115;color:#e8eaee}
  main{background:#171a21;border-color:#2a2f3a;box-shadow:none}
  .url{background:#10131a;border-color:#2a2f3a}
  .note{color:#9aa3b2}
  .ok{color:#4ade80}
  .bad{color:#f87171}
  a{color:#7aa7ff}
}`;

function htmlDocument(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${escapeHtml(title)}</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>`;
}

function successPage(npub: string): string {
  return htmlDocument(
    "Signed in to OpenBelfry",
    `<h1 class="ok">Signed in</h1>
<p>Signed in to OpenBelfry as ${escapeHtml(npub)} — you can close this tab.</p>
<p class="note">Return to your terminal to finish setup.</p>`,
  );
}

function errorPage(
  message: string,
  opts: { interactiveUrl?: string; approvalUrl?: string; csrf?: boolean; title?: string } = {},
): string {
  const parts: string[] = [];
  parts.push(`<h1 class="bad">${escapeHtml(opts.title ?? "Sign-in failed")}</h1>`);
  parts.push(`<p>${escapeHtml(message)}</p>`);
  if (opts.interactiveUrl) {
    parts.push(
      `<p><a href="${escapeHtml(opts.interactiveUrl)}">Continue to the interactive sign-in page</a></p>`,
    );
    parts.push(`<p class="url">${escapeHtml(opts.interactiveUrl)}</p>`);
  }
  if (opts.approvalUrl && !opts.csrf) {
    parts.push(
      `<p class="note">If this is a new app, an admin may need to approve it at <a href="${escapeHtml(opts.approvalUrl)}">${escapeHtml(opts.approvalUrl)}</a>.</p>`,
    );
  }
  parts.push(`<p class="note">No session was saved. You can close this tab and run setup again.</p>`);
  return htmlDocument(opts.title ?? "Sign-in failed", parts.join("\n"));
}

function statesMatch(actual: string | null | undefined, expected: string): boolean {
  if (!actual) return false;
  const a = Buffer.from(actual, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function sendResponse(
  res: ServerResponse,
  status: number,
  body: string,
  contentType = "text/html; charset=utf-8",
): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve();
    };
    res.once("finish", finish);
    res.once("close", finish);
    res.writeHead(status, {
      "Content-Type": contentType,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    });
    res.end(body, finish);
  });
}

function sendRedirect(res: ServerResponse, location: string): Promise<void> {
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve();
    };
    res.once("finish", finish);
    res.once("close", finish);
    res.writeHead(302, {
      Location: location,
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Type": "text/html; charset=utf-8",
    });
    res.end(
      `<!doctype html><meta charset="utf-8"><title>Sign-in redirect</title>` +
        `<p>Continue signing in: <a href="${escapeHtml(location)}">${escapeHtml(location)}</a></p>`,
      finish,
    );
  });
}

async function closeServer(server: Server): Promise<void> {
  await new Promise<void>((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      resolve();
    };
    server.close(finish);
    server.closeAllConnections?.();
  });
}

function buildAuthorizeUrl(
  base: string,
  params: {
    clientId: string;
    redirectUri: string;
    state: string;
    challenge: string;
    promptNone: boolean;
  },
): string {
  const url = new URL(base);
  url.searchParams.set("client_id", params.clientId);
  url.searchParams.set("redirect_uri", params.redirectUri);
  url.searchParams.set("state", params.state);
  url.searchParams.set("code_challenge", params.challenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("scope", "policy:belfry-event");
  if (params.promptNone) url.searchParams.set("prompt", "none");
  else url.searchParams.delete("prompt");
  return url.toString();
}

interface TokenExchangeContext {
  fetchImpl: FetchLike;
  tokenUrl: string;
  authorizeUrl: string;
  revokeUrl: string;
  logoutUrl: string;
  clientId: string;
  redirectUri: string;
  code: string;
  verifier: string;
  domain: string;
  origin: string;
  apiBaseUrl: string;
  mode: BrowserAuthMode;
  nip05?: string;
  interactiveAuthorizeUrl: string;
}

async function exchangeCodeForSession(ctx: TokenExchangeContext): Promise<BelfrySession> {
  let res: Response;
  try {
    res = await ctx.fetchImpl(ctx.tokenUrl, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_type: "authorization_code",
        code: ctx.code,
        client_id: ctx.clientId,
        redirect_uri: ctx.redirectUri,
        code_verifier: ctx.verifier,
      }),
    });
  } catch (error) {
    throw new BrowserAuthError(
      `Token exchange failed: ${(error as Error).message}`,
      "token_exchange_failed",
      { interactiveAuthorizeUrl: ctx.interactiveAuthorizeUrl },
    );
  }
  const text = await res.text().catch(() => "");
  let body: Record<string, unknown> = {};
  if (text.trim()) {
    try {
      const parsed = JSON.parse(text) as unknown;
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        body = parsed as Record<string, unknown>;
      }
    } catch {
      body = {};
    }
  }
  if (!res.ok) {
    const detail =
      (typeof body.error_description === "string" && body.error_description) ||
      (typeof body.message === "string" && body.message) ||
      (typeof body.error === "string" && body.error) ||
      `${res.status} ${res.statusText || "request failed"}`;
    throw new BrowserAuthError(
      `Token exchange failed (HTTP ${res.status}): ${detail}`,
      "token_exchange_failed",
      { status: res.status, interactiveAuthorizeUrl: ctx.interactiveAuthorizeUrl },
    );
  }
  const responsePubkey =
    typeof body.pubkey === "string" && body.pubkey ? body.pubkey.toLowerCase() : undefined;
  const responseNpub =
    typeof body.npub === "string" && body.npub
      ? body.npub
      : responsePubkey
        ? (hexToNpub(responsePubkey) ?? undefined)
        : undefined;
  const expiresIn =
    typeof body.expires_in === "number" && Number.isFinite(body.expires_in)
      ? body.expires_in
      : undefined;
  const refreshExpiresIn =
    typeof body.refresh_expires_in === "number" && Number.isFinite(body.refresh_expires_in)
      ? body.refresh_expires_in
      : undefined;
  const nowMs = Date.now();
  const session: BelfrySession = {
    version: 1,
    domain: ctx.domain,
    belfryOrigin: ctx.origin,
    apiBaseUrl: ctx.apiBaseUrl,
    mode: ctx.mode,
    createdAt: new Date(nowMs).toISOString(),
    clientId: ctx.clientId,
    pubkey: responsePubkey,
    npub: responseNpub,
    nip05: ctx.nip05,
    bunkerUrl: typeof body.bunker_url === "string" && body.bunker_url ? body.bunker_url : undefined,
    tokenType: typeof body.token_type === "string" ? body.token_type : undefined,
    scope: typeof body.scope === "string" ? body.scope : undefined,
    accessToken: typeof body.access_token === "string" ? body.access_token : undefined,
    refreshToken: typeof body.refresh_token === "string" ? body.refresh_token : undefined,
    expiresAt:
      expiresIn !== undefined ? new Date(nowMs + expiresIn * 1000).toISOString() : undefined,
    refreshExpiresAt:
      refreshExpiresIn !== undefined
        ? new Date(nowMs + refreshExpiresIn * 1000).toISOString()
        : undefined,
    authorizeUrl: ctx.authorizeUrl,
    tokenUrl: ctx.tokenUrl,
    revokeUrl: ctx.revokeUrl,
    logoutUrl: ctx.logoutUrl,
  };
  return session;
}

export async function runBrowserAuthFlow(
  options: BrowserAuthFlowOptions,
): Promise<BrowserAuthFlowResult> {
  const domain = options.domain.trim().toLowerCase();
  if (!domain) throw new Error("A belfry domain is required (--belfry <domain>).");
  const mode: BrowserAuthMode = options.mode ?? "connect";
  if (mode !== "connect" && mode !== "oauth") {
    throw new Error('--mode must be "connect" or "oauth"');
  }
  const DEFAULT_CALLBACK_PORT = 43123;
  const requestedPort = options.port ?? DEFAULT_CALLBACK_PORT;
  if (!Number.isInteger(requestedPort) || requestedPort < 0 || requestedPort > 65535) {
    throw new Error("--port must be a valid TCP port (0 = ephemeral)");
  }
  const timeoutMs = options.timeoutMs ?? 180_000;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("--timeout must be a positive number of seconds");
  }
  const fetchImpl: FetchLike = options.fetchImpl ?? ((url, init) => fetch(url, init));
  const origin = (options.belfryOrigin ?? `https://${domain}`).replace(/\/+$/, "");
  const discovery = options.discoveryUrl
    ? await fetchDiscoveryUrl(options.discoveryUrl, fetchImpl)
    : await fetchDiscovery(origin, fetchImpl);
  const endpoints = computeAuthEndpoints(origin, domain, discovery, mode, options.appsOrigin);
  const apiBaseUrl = apiBaseFrom(origin, domain, discovery);
  const clientId = options.clientId?.trim() || "openbelfry-mcp";
  const approvalUrl = /^(localhost|127\.|\[::1\]|::1)/i.test(domain)
    ? `${origin}/apps`
    : `https://belfry.${domain}/apps`;

  // Two independent PKCE/state pairs: silent (prompt=none) and interactive fallback.
  // Default is the normal /connect/authorize page (interactive); --silent opts into prompt=none.
  const silentFirst = Boolean(options.silent);
  const silentVerifier = generateCodeVerifier();
  const silentChallenge = generateCodeChallenge(silentVerifier);
  const silentState = generateState();
  const interactiveVerifier = generateCodeVerifier();
  const interactiveChallenge = generateCodeChallenge(interactiveVerifier);
  const interactiveState = generateState();

  let redirectUri = "";
  let silentAuthorizeUrl = "";
  let interactiveAuthorizeUrl = "";
  let phase: "silent" | "interactive" = silentFirst ? "silent" : "interactive";
  let expectedState = silentFirst ? silentState : interactiveState;
  let activeVerifier = silentFirst ? silentVerifier : interactiveVerifier;
  let successFlow: "silent" | "interactive" = silentFirst ? "silent" : "interactive";

  let settled = false;
  let resolveOutcome!: (result: BrowserAuthFlowResult) => void;
  let rejectOutcome!: (error: Error) => void;
  const outcomePromise = new Promise<BrowserAuthFlowResult>((resolve, reject) => {
    resolveOutcome = resolve;
    rejectOutcome = reject;
  });
  // Prevent an unhandled rejection warning if the caller has not awaited yet.
  outcomePromise.catch(() => undefined);

  const finishOk = (result: BrowserAuthFlowResult): void => {
    if (settled) return;
    settled = true;
    resolveOutcome(result);
  };
  const finishErr = (error: Error): void => {
    if (settled) return;
    settled = true;
    rejectOutcome(error);
  };

  async function completeCallback(
    res: ServerResponse,
    code: string,
    verifier: string,
    flow: "silent" | "interactive",
  ): Promise<void> {
    let session: BelfrySession;
    let sessionFile: string;
    try {
      session = await exchangeCodeForSession({
        fetchImpl,
        tokenUrl: endpoints.tokenUrl,
        authorizeUrl: endpoints.authorizeUrl,
        revokeUrl: endpoints.revokeUrl,
        logoutUrl: endpoints.logoutUrl,
        clientId,
        redirectUri,
        code,
        verifier,
        domain,
        origin,
        apiBaseUrl,
        mode,
        nip05: options.nip05,
        interactiveAuthorizeUrl,
      });
      sessionFile = saveSession(session);
    } catch (error) {
      const message = (error as Error).message;
      await sendResponse(
        res,
        502,
        errorPage(message, { interactiveUrl: interactiveAuthorizeUrl, approvalUrl }),
      );
      finishErr(error instanceof Error ? error : new Error(message));
      return;
    }
    const label = session.npub || session.pubkey || "your key";
    await sendResponse(res, 200, successPage(label));
    finishOk({
      session,
      sessionFile,
      flow,
      authorizeUrl: flow === "silent" ? silentAuthorizeUrl : interactiveAuthorizeUrl,
      interactiveAuthorizeUrl,
      redirectUri,
      discovery,
    });
  }

  const server: Server = createServer((req, res) => {
    void (async () => {
      try {
        const url = new URL(req.url ?? "/", "http://127.0.0.1");
        if (url.pathname !== "/callback") {
          await sendResponse(res, 404, "Not found", "text/plain; charset=utf-8");
          return;
        }
        if (settled) {
          await sendResponse(
            res,
            400,
            errorPage("This sign-in has already completed.", {
              title: "Sign-in already completed",
              csrf: true,
            }),
          );
          return;
        }
        const state = url.searchParams.get("state");
        // Strict state validation FIRST — for both success and error callbacks.
        if (!statesMatch(state, expectedState)) {
          const message = "Sign-in state did not match (possible CSRF). No session was saved.";
          await sendResponse(
            res,
            400,
            errorPage(message, {
              title: "Sign-in failed — security check",
              csrf: true,
            }),
          );
          finishErr(
            new BrowserAuthError(
              "OAuth state mismatch: possible CSRF; aborting without saving a session.",
              "state_mismatch",
              { status: 400, interactiveAuthorizeUrl },
            ),
          );
          return;
        }

        const error = url.searchParams.get("error");
        const errorDescription = url.searchParams.get("error_description");
        if (error) {
          if (phase === "silent" && error === "login_required") {
            // Not signed in to Belfry in this browser: seamlessly hand the browser to the
            // interactive sign-in page with a fresh PKCE verifier/challenge and state.
            phase = "interactive";
            expectedState = interactiveState;
            activeVerifier = interactiveVerifier;
            successFlow = "interactive";
            options.onStatus?.(
              `No active browser session (login_required); continuing with interactive sign-in:\n${interactiveAuthorizeUrl}`,
            );
            await sendRedirect(res, interactiveAuthorizeUrl);
            return;
          }
          const reason = `${error}${errorDescription ? ` (${errorDescription})` : ""}`;
          const message = `Sign-in failed: ${reason}.`;
          await sendResponse(
            res,
            400,
            errorPage(message, { interactiveUrl: interactiveAuthorizeUrl, approvalUrl }),
          );
          const helpful =
            `${message}\n` +
            `Direct sign-in URL: ${interactiveAuthorizeUrl}\n` +
            `If this is a new app, an admin may need to approve it at ${approvalUrl}.`;
          finishErr(
            new BrowserAuthError(helpful, error === "login_required" ? "login_required" : "oauth_error", {
              status: 400,
              interactiveAuthorizeUrl,
            }),
          );
          return;
        }

        const code = url.searchParams.get("code");
        if (!code) {
          const message = "The sign-in callback did not include an authorization code.";
          await sendResponse(
            res,
            400,
            errorPage(message, { interactiveUrl: interactiveAuthorizeUrl, approvalUrl }),
          );
          finishErr(
            new BrowserAuthError(message, "missing_code", {
              status: 400,
              interactiveAuthorizeUrl,
            }),
          );
          return;
        }
        await completeCallback(res, code, activeVerifier, successFlow);
      } catch (error) {
        try {
          if (!res.headersSent) {
            await sendResponse(res, 500, errorPage((error as Error).message));
          }
        } catch {
          // ignore
        }
        finishErr(error instanceof Error ? error : new Error(String(error)));
      }
    })();
  });

  const listenOn = (port: number): Promise<void> =>
    new Promise<void>((resolve, reject) => {
      const onError = (error: Error) => {
        server.off("listening", onListening);
        reject(error);
      };
      const onListening = () => {
        server.off("error", onError);
        resolve();
      };
      server.once("error", onError);
      server.once("listening", onListening);
      server.listen(port, "127.0.0.1");
    });

  let portFallback = false;
  try {
    await listenOn(requestedPort);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (requestedPort !== 0 && code === "EADDRINUSE") {
      portFallback = true;
      await listenOn(0);
    } else {
      throw error;
    }
  }
  const address = server.address();
  const actualPort =
    typeof address === "object" && address !== null ? address.port : requestedPort;
  redirectUri = `http://127.0.0.1:${actualPort}/callback`;
  if (portFallback) {
    console.error(
      `Callback port ${requestedPort} is already in use; bound ephemeral port ${actualPort} instead.`,
    );
    console.error(
      `Fallback redirect_uri ${redirectUri} needs its own one-time approval at ${approvalUrl}.`,
    );
  }
  options.onStatus?.(
    `Callback redirect_uri: ${redirectUri}\n` +
      `This redirect_uri must be approved once at ${approvalUrl} (Apps) before signing in.`,
  );

  silentAuthorizeUrl = buildAuthorizeUrl(endpoints.authorizeUrl, {
    clientId,
    redirectUri,
    state: silentState,
    challenge: silentChallenge,
    promptNone: true,
  });
  interactiveAuthorizeUrl = buildAuthorizeUrl(endpoints.authorizeUrl, {
    clientId,
    redirectUri,
    state: interactiveState,
    challenge: interactiveChallenge,
    promptNone: false,
  });

  const timer = setTimeout(() => {
    const seconds = Math.max(1, Math.round(timeoutMs / 1000));
    const message =
      `Timed out waiting for sign-in after ${seconds}s.\n` +
      `Direct sign-in URL: ${interactiveAuthorizeUrl}\n` +
      `If this is a new app, an admin may need to approve it at ${approvalUrl}.`;
    finishErr(
      new BrowserAuthError(message, "timeout", {
        interactiveAuthorizeUrl,
      }),
    );
  }, timeoutMs);
  timer.unref?.();

  const initialUrl = phase === "silent" ? silentAuthorizeUrl : interactiveAuthorizeUrl;
  try {
    options.onStatus?.(
      phase === "silent"
        ? `Checking for an existing ${domain} browser session (prompt=none)…`
        : `Opening ${domain} sign-in page (${mode}) with PKCE S256 (no prompt=none)…`,
    );
    if (phase === "silent") options.onStatus?.(`Silent authorize URL:\n${silentAuthorizeUrl}`);
    if (options.noBrowser && !options.onAuthorizeUrl) {
      options.onStatus?.(`Open this URL in a browser:\n${initialUrl}`);
    } else if (options.onAuthorizeUrl) {
      await options.onAuthorizeUrl(initialUrl, phase);
    } else {
      openBrowser(initialUrl);
    }
  } catch (error) {
    finishErr(error instanceof Error ? error : new Error(String(error)));
  }

  let result: BrowserAuthFlowResult;
  try {
    result = await outcomePromise;
  } finally {
    clearTimeout(timer);
    await closeServer(server);
  }
  return result;
}
