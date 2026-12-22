import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BrowserAuthError,
  runBrowserAuthFlow,
  type BrowserAuthFlowOptions,
  type BrowserAuthFlowResult,
} from "../src/auth/browserFlow.js";
import { hexToNpub } from "../src/utils/nostr.js";

const PUBKEY = "a1".repeat(32);
const NPUB = hexToNpub(PUBKEY)!;

type Scenario =
  | "loggedIn"
  | "notLoggedIn"
  | "accessDenied"
  | "wrongStateCode"
  | "wrongStateError";

interface AuthorizeRecord {
  path: string;
  params: Record<string, string>;
}

interface MockBelfry {
  url: string;
  authorizeRequests: AuthorizeRecord[];
  tokenRequests: Array<Record<string, unknown>>;
  close: () => Promise<void>;
}

function b64urlSha256(value: string): string {
  return createHash("sha256").update(value, "ascii").digest("base64url");
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  return Buffer.concat(chunks).toString("utf8");
}

async function startMockBelfry(scenario: Scenario): Promise<MockBelfry> {
  const authorizeRequests: AuthorizeRecord[] = [];
  const tokenRequests: Array<Record<string, unknown>> = [];
  const codes = new Map<
    string,
    { challenge: string; redirectUri: string; clientId: string }
  >();
  let baseUrl = "";
  let counter = 0;

  const sendJson = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    res.end(JSON.stringify(body));
  };
  const redirect = (res: ServerResponse, location: string) => {
    res.writeHead(302, { Location: location, "Cache-Control": "no-store" });
    res.end();
  };
  const issueCode = (
    res: ServerResponse,
    prefix: string,
    url: URL,
    stateOverride?: string,
  ) => {
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    const state = stateOverride ?? url.searchParams.get("state") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    const clientId = url.searchParams.get("client_id") ?? "";
    const code = `${prefix}-code-${counter++}`;
    codes.set(code, { challenge, redirectUri, clientId });
    const back = new URL(redirectUri);
    back.searchParams.set("code", code);
    back.searchParams.set("state", state);
    redirect(res, back.toString());
  };
  const redirectError = (
    res: ServerResponse,
    redirectUri: string,
    error: string,
    state: string,
    description?: string,
  ) => {
    const back = new URL(redirectUri);
    back.searchParams.set("error", error);
    back.searchParams.set("state", state);
    if (description) back.searchParams.set("error_description", description);
    redirect(res, back.toString());
  };

  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname === "/.well-known/belfry.json") {
      sendJson(res, 200, {
        belfry: "test",
        name: "Test Belfry",
        domain: "belfry.test",
        console: baseUrl,
        api: { base: `${baseUrl}/api/v1`, me: `${baseUrl}/api/v1/me` },
        relays: {
          community: "wss://relay.belfry.test",
          groups: "wss://groups.belfry.test",
          signer: ["wss://bunker.belfry.test"],
        },
        encrypted: { format: 3 },
        sign_in: {
          keycast: baseUrl,
          connect: {
            authorize: `${baseUrl}/connect/authorize`,
            token: `${baseUrl}/connect/token`,
            logout: `${baseUrl}/connect/logout`,
          },
        },
      });
      return;
    }

    if (url.pathname === "/connect/authorize" || url.pathname === "/api/oauth/authorize") {
      authorizeRequests.push({ path: url.pathname, params: Object.fromEntries(url.searchParams) });
      const redirectUri = url.searchParams.get("redirect_uri") ?? "";
      const state = url.searchParams.get("state") ?? "";
      const isSilent = url.searchParams.get("prompt") === "none";
      if (isSilent) {
        switch (scenario) {
          case "loggedIn":
            issueCode(res, "silent", url);
            return;
          case "notLoggedIn":
            redirectError(res, redirectUri, "login_required", state);
            return;
          case "accessDenied":
            redirectError(res, redirectUri, "access_denied", state, "User cancelled");
            return;
          case "wrongStateCode":
            issueCode(res, "silent", url, "wrong-state");
            return;
          case "wrongStateError":
            redirectError(res, redirectUri, "login_required", "wrong-state");
            return;
        }
      }
      // Interactive sign-in: the user completes Belfry's sign-in page.
      issueCode(res, "interactive", url);
      return;
    }

    if (url.pathname === "/connect/token" || url.pathname === "/api/oauth/token") {
      const bodyText = await readBody(req);
      let body: Record<string, unknown> = {};
      try {
        const parsed = JSON.parse(bodyText) as unknown;
        if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
          body = parsed as Record<string, unknown>;
        }
      } catch {
        body = {};
      }
      tokenRequests.push(body);
      const code = typeof body.code === "string" ? body.code : "";
      const stored = codes.get(code);
      if (!stored) {
        sendJson(res, 400, { error: "invalid_grant" });
        return;
      }
      codes.delete(code);
      const verifier = typeof body.code_verifier === "string" ? body.code_verifier : "";
      if (
        b64urlSha256(verifier) !== stored.challenge ||
        body.redirect_uri !== stored.redirectUri ||
        body.client_id !== stored.clientId
      ) {
        sendJson(res, 400, { error: "invalid_grant" });
        return;
      }
      const base = {
        bunker_url: `bunker://${PUBKEY}?relay=wss%3A%2F%2Fbunker.belfry.test&secret=test-secret`,
        token_type: "bunker",
        pubkey: PUBKEY,
        npub: NPUB,
      };
      if (url.pathname === "/api/oauth/token") {
        sendJson(res, 200, {
          ...base,
          access_token: "test-access-token",
          refresh_token: "test-refresh-token",
          expires_in: 3600,
          scope: "policy:belfry-event",
        });
      } else {
        sendJson(res, 200, base);
      }
      return;
    }

    if (url.pathname === "/connect/revoke" || url.pathname === "/api/oauth/revoke") {
      await readBody(req);
      sendJson(res, 200, {});
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  baseUrl = `http://127.0.0.1:${port}`;
  return {
    url: baseUrl,
    authorizeRequests,
    tokenRequests,
    close: () =>
      new Promise<void>((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          resolve();
        };
        server.close(finish);
        server.closeAllConnections?.();
      }),
  };
}

/** Ask the OS for a currently free TCP port (never assume 43123 is free in tests). */
async function getFreePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      probe.off("error", reject);
      resolve();
    });
  });
  const address = probe.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  await new Promise<void>((resolve) => {
    probe.close(() => resolve());
    probe.closeAllConnections?.();
  });
  return port;
}

function captureFlow(options: BrowserAuthFlowOptions): {
  urlPromise: Promise<string>;
  outcome: Promise<
    | { ok: true; result: BrowserAuthFlowResult }
    | { ok: false; error: Error }
  >;
} {
  let resolveUrl!: (url: string) => void;
  const urlPromise = new Promise<string>((resolve) => {
    resolveUrl = resolve;
  });
  const flowPromise = runBrowserAuthFlow({
    ...options,
    onAuthorizeUrl: (url) => {
      resolveUrl(url);
    },
  });
  const outcome = flowPromise.then(
    (result) => ({ ok: true as const, result }),
    (error: Error) => ({ ok: false as const, error }),
  );
  return { urlPromise, outcome };
}

function savedSession() {
  const file = process.env.OPENBELFRY_SESSION_PATH!;
  return {
    file,
    exists: () => existsSync(file),
    mode: () => statSync(file).mode & 0o777,
    json: () => JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>,
  };
}

const activeMocks: MockBelfry[] = [];
const originalSessionPath = process.env.OPENBELFRY_SESSION_PATH;

beforeEach(() => {
  const dir = mkdtempSync(join(tmpdir(), "openbelfry-setup-flow-"));
  process.env.OPENBELFRY_SESSION_PATH = join(dir, "session.json");
});

afterEach(async () => {
  if (originalSessionPath === undefined) delete process.env.OPENBELFRY_SESSION_PATH;
  else process.env.OPENBELFRY_SESSION_PATH = originalSessionPath;
  while (activeMocks.length > 0) {
    await activeMocks.pop()?.close();
  }
});

describe("browser auth flow (real mock Belfry HTTP server)", () => {
  it("default flow: opens normal /connect/authorize with no prompt=none, exchanges PKCE, saves 0600 session and serves npub HTML", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const port = await getFreePort();
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      mode: "connect",
      port,
    });
    const initialUrl = new URL(await urlPromise);
    expect(initialUrl.toString()).toContain(`${mock.url}/connect/authorize`);
    expect(initialUrl.searchParams.get("prompt")).toBeNull();
    expect(initialUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(initialUrl.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const state = initialUrl.searchParams.get("state");
    expect(state).toBeTruthy();
    expect(initialUrl.searchParams.get("redirect_uri")).toBe(
      `http://127.0.0.1:${port}/callback`,
    );

    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    expect(authorizeRes.status).toBe(302);
    const callbackUrl = authorizeRes.headers.get("location");
    expect(callbackUrl).toBeTruthy();
    expect(callbackUrl).toContain("/callback?code=interactive-code-");
    expect(new URL(callbackUrl!).searchParams.get("state")).toBe(state);

    const callbackRes = await fetch(callbackUrl!, { redirect: "manual" });
    expect(callbackRes.status).toBe(200);
    const html = await callbackRes.text();
    expect(html).toContain(`Signed in to OpenBelfry as ${NPUB}`);
    expect(html).toContain("you can close this tab");

    const out = await outcome;
    expect(out.ok).toBe(true);
    if (!out.ok) throw out.error;
    expect(out.result.flow).toBe("interactive");
    expect(out.result.redirectUri).toBe(`http://127.0.0.1:${port}/callback`);

    expect(mock.authorizeRequests).toHaveLength(1);
    expect(mock.authorizeRequests[0]!.params.prompt).toBeUndefined();
    expect(mock.tokenRequests).toHaveLength(1);
    expect(b64urlSha256(String(mock.tokenRequests[0]!.code_verifier))).toBe(
      initialUrl.searchParams.get("code_challenge"),
    );

    const session = savedSession();
    expect(session.exists()).toBe(true);
    expect(session.mode()).toBe(0o600);
    const saved = session.json();
    expect(saved.domain).toBe("belfry.test");
    expect(saved.mode).toBe("connect");
    expect(saved.pubkey).toBe(PUBKEY);
    expect(saved.npub).toBe(NPUB);
    expect(String(saved.bunkerUrl)).toContain("bunker://");
    expect(saved.authorizeUrl).toBe(`${mock.url}/connect/authorize`);
    expect(saved.tokenUrl).toBe(`${mock.url}/connect/token`);
    expect(saved.belfryOrigin).toBe(mock.url);
  });

  it("--silent: prompt=none immediate code completes silently, exchanges PKCE, saves 0600 session and serves npub HTML", async () => {
    const mock = await startMockBelfry("loggedIn");
    activeMocks.push(mock);
    const port = await getFreePort();
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      mode: "connect",
      port,
      silent: true,
    });
    const initialUrl = new URL(await urlPromise);
    expect(initialUrl.toString()).toContain(`${mock.url}/connect/authorize`);
    expect(initialUrl.searchParams.get("prompt")).toBe("none");
    expect(initialUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(initialUrl.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const state = initialUrl.searchParams.get("state");
    expect(state).toBeTruthy();
    expect(initialUrl.searchParams.get("redirect_uri")).toBe(
      `http://127.0.0.1:${port}/callback`,
    );

    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    expect(authorizeRes.status).toBe(302);
    const callbackUrl = authorizeRes.headers.get("location");
    expect(callbackUrl).toBeTruthy();
    expect(callbackUrl).toContain("/callback?code=silent-code-");
    expect(new URL(callbackUrl!).searchParams.get("state")).toBe(state);

    const callbackRes = await fetch(callbackUrl!, { redirect: "manual" });
    expect(callbackRes.status).toBe(200);
    const html = await callbackRes.text();
    expect(html).toContain(`Signed in to OpenBelfry as ${NPUB}`);
    expect(html).toContain("you can close this tab");

    const out = await outcome;
    expect(out.ok).toBe(true);
    if (!out.ok) throw out.error;
    expect(out.result.flow).toBe("silent");

    expect(mock.authorizeRequests).toHaveLength(1);
    expect(mock.authorizeRequests[0]!.params.prompt).toBe("none");
    expect(mock.tokenRequests).toHaveLength(1);
    const tokenReq = mock.tokenRequests[0]!;
    expect(String(tokenReq.code)).toContain("silent-code-");
    expect(b64urlSha256(String(tokenReq.code_verifier))).toBe(
      initialUrl.searchParams.get("code_challenge"),
    );

    const session = savedSession();
    expect(session.exists()).toBe(true);
    expect(session.mode()).toBe(0o600);
    const saved = session.json();
    expect(saved.domain).toBe("belfry.test");
    expect(saved.mode).toBe("connect");
    expect(saved.pubkey).toBe(PUBKEY);
    expect(saved.npub).toBe(NPUB);
    expect(String(saved.bunkerUrl)).toContain("bunker://");
    expect(saved.authorizeUrl).toBe(`${mock.url}/connect/authorize`);
    expect(saved.tokenUrl).toBe(`${mock.url}/connect/token`);
    expect(saved.belfryOrigin).toBe(mock.url);
  });

  it("--silent: login_required triggers automatic 302 to interactive authorize with fresh PKCE + state", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const port = await getFreePort();
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      mode: "connect",
      port,
      silent: true,
    });
    const initialUrl = new URL(await urlPromise);
    expect(initialUrl.searchParams.get("prompt")).toBe("none");
    const silentState = initialUrl.searchParams.get("state")!;
    const silentChallenge = initialUrl.searchParams.get("code_challenge")!;

    // prompt=none -> Belfry says login_required
    const silentAuthorizeRes = await fetch(initialUrl, { redirect: "manual" });
    expect(silentAuthorizeRes.status).toBe(302);
    const silentCallback = silentAuthorizeRes.headers.get("location")!;
    const silentCallbackUrl = new URL(silentCallback);
    expect(silentCallbackUrl.searchParams.get("error")).toBe("login_required");
    expect(silentCallbackUrl.searchParams.get("state")).toBe(silentState);

    // Our local callback validates state, then 302s the browser straight to interactive sign-in.
    const redirectRes = await fetch(silentCallback, { redirect: "manual" });
    expect(redirectRes.status).toBe(302);
    const interactiveLocation = redirectRes.headers.get("location");
    expect(interactiveLocation).toBeTruthy();
    const interactiveUrl = new URL(interactiveLocation!);
    expect(interactiveUrl.toString()).toContain(`${mock.url}/connect/authorize`);
    expect(interactiveUrl.searchParams.get("prompt")).toBeNull();
    expect(interactiveUrl.searchParams.get("state")).toBeTruthy();
    expect(interactiveUrl.searchParams.get("state")).not.toBe(silentState);
    expect(interactiveUrl.searchParams.get("code_challenge")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(interactiveUrl.searchParams.get("code_challenge")).not.toBe(silentChallenge);
    expect(interactiveUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(interactiveUrl.searchParams.get("redirect_uri")).toBe(
      initialUrl.searchParams.get("redirect_uri"),
    );

    // Interactive authorize -> callback with code + fresh state.
    const interactiveAuthorizeRes = await fetch(interactiveUrl, { redirect: "manual" });
    expect(interactiveAuthorizeRes.status).toBe(302);
    const interactiveCallback = interactiveAuthorizeRes.headers.get("location")!;
    expect(interactiveCallback).toContain("/callback?code=interactive-code-");
    expect(new URL(interactiveCallback).searchParams.get("state")).toBe(
      interactiveUrl.searchParams.get("state"),
    );

    const callbackRes = await fetch(interactiveCallback, { redirect: "manual" });
    expect(callbackRes.status).toBe(200);
    const html = await callbackRes.text();
    expect(html).toContain(`Signed in to OpenBelfry as ${NPUB}`);
    expect(html).toContain("you can close this tab");

    const out = await outcome;
    expect(out.ok).toBe(true);
    if (!out.ok) throw out.error;
    expect(out.result.flow).toBe("interactive");

    expect(mock.authorizeRequests).toHaveLength(2);
    expect(mock.authorizeRequests[0]!.params.prompt).toBe("none");
    expect(mock.authorizeRequests[1]!.params.prompt).toBeUndefined();
    expect(mock.authorizeRequests[1]!.params.state).toBe(
      interactiveUrl.searchParams.get("state"),
    );
    expect(mock.authorizeRequests[1]!.params.code_challenge).toBe(
      interactiveUrl.searchParams.get("code_challenge"),
    );

    // Only the interactive code is exchanged, using the fresh verifier.
    expect(mock.tokenRequests).toHaveLength(1);
    expect(String(mock.tokenRequests[0]!.code)).toContain("interactive-code-");
    expect(b64urlSha256(String(mock.tokenRequests[0]!.code_verifier))).toBe(
      interactiveUrl.searchParams.get("code_challenge"),
    );

    const session = savedSession();
    expect(session.exists()).toBe(true);
    expect(session.mode()).toBe(0o600);
    const saved = session.json();
    expect(saved.pubkey).toBe(PUBKEY);
    expect(saved.npub).toBe(NPUB);
    expect(String(saved.bunkerUrl)).toContain("bunker://");
  });

  it("state mismatch on ?code -> HTTP 400 HTML error, rejects, saves no session", async () => {
    const mock = await startMockBelfry("wrongStateCode");
    activeMocks.push(mock);
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      port: await getFreePort(),
      silent: true,
    });
    const initialUrl = await urlPromise;
    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    const callbackUrl = authorizeRes.headers.get("location")!;
    expect(callbackUrl).toContain("state=wrong-state");

    const callbackRes = await fetch(callbackUrl, { redirect: "manual" });
    expect(callbackRes.status).toBe(400);
    const html = await callbackRes.text();
    expect(html.toLowerCase()).toContain("state did not match");
    expect(html.toLowerCase()).toContain("csrf");
    expect(callbackRes.headers.get("location")).toBeNull();

    const out = await outcome;
    expect(out.ok).toBe(false);
    if (out.ok) throw new Error("expected rejection");
    expect(out.error).toBeInstanceOf(BrowserAuthError);
    expect((out.error as BrowserAuthError).code).toBe("state_mismatch");

    expect(mock.tokenRequests).toHaveLength(0);
    expect(mock.authorizeRequests).toHaveLength(1);
    expect(savedSession().exists()).toBe(false);
  });

  it("state mismatch on ?error=login_required -> HTTP 400 HTML error and no redirect", async () => {
    const mock = await startMockBelfry("wrongStateError");
    activeMocks.push(mock);
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      port: await getFreePort(),
      silent: true,
    });
    const initialUrl = await urlPromise;
    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    const callbackUrl = authorizeRes.headers.get("location")!;
    expect(callbackUrl).toContain("error=login_required");
    expect(callbackUrl).toContain("state=wrong-state");

    const callbackRes = await fetch(callbackUrl, { redirect: "manual" });
    expect(callbackRes.status).toBe(400);
    const html = await callbackRes.text();
    expect(html.toLowerCase()).toContain("csrf");
    // Crucially: no 302 to the interactive authorize URL on state mismatch.
    expect(callbackRes.status).not.toBe(302);
    expect(callbackRes.headers.get("location")).toBeNull();

    const out = await outcome;
    expect(out.ok).toBe(false);
    if (out.ok) throw new Error("expected rejection");
    expect((out.error as BrowserAuthError).code).toBe("state_mismatch");

    // No interactive authorize attempt was made.
    expect(mock.authorizeRequests).toHaveLength(1);
    expect(mock.tokenRequests).toHaveLength(0);
    expect(savedSession().exists()).toBe(false);
  });

  it("--interactive alias keeps the default flow (no prompt=none on the initial authorize URL)", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      discoveryUrl: `${mock.url}/.well-known/belfry.json`,
      port: await getFreePort(),
      interactive: true,
    });
    const initialUrl = new URL(await urlPromise);
    expect(initialUrl.searchParams.get("prompt")).toBeNull();
    expect(initialUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(initialUrl.searchParams.get("state")).toBeTruthy();
    expect(initialUrl.searchParams.get("code_challenge")).toBeTruthy();

    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    expect(authorizeRes.status).toBe(302);
    const callbackUrl = authorizeRes.headers.get("location")!;
    expect(callbackUrl).toContain("/callback?code=interactive-code-");
    const callbackRes = await fetch(callbackUrl, { redirect: "manual" });
    expect(callbackRes.status).toBe(200);
    expect(await callbackRes.text()).toContain(`Signed in to OpenBelfry as ${NPUB}`);

    const out = await outcome;
    expect(out.ok).toBe(true);
    if (!out.ok) throw out.error;
    expect(out.result.flow).toBe("interactive");

    expect(mock.authorizeRequests).toHaveLength(1);
    expect(mock.authorizeRequests[0]!.params.prompt).toBeUndefined();
    expect(mock.tokenRequests).toHaveLength(1);
    expect(savedSession().exists()).toBe(true);
    expect(savedSession().mode()).toBe(0o600);
  });

  it("other OAuth error (access_denied): serves error HTML, rejects cleanly with direct sign-in URL and approval note, no hang", async () => {
    const mock = await startMockBelfry("accessDenied");
    activeMocks.push(mock);
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      port: await getFreePort(),
      silent: true,
    });
    const initialUrl = await urlPromise;
    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    const callbackUrl = authorizeRes.headers.get("location")!;
    expect(callbackUrl).toContain("error=access_denied");

    const callbackRes = await fetch(callbackUrl, { redirect: "manual" });
    expect(callbackRes.status).toBe(400);
    const html = await callbackRes.text();
    expect(html).toContain("access_denied");
    expect(html).toContain("https://belfry.belfry.test/apps");
    expect(html).toContain("/connect/authorize");

    const out = await outcome;
    expect(out.ok).toBe(false);
    if (out.ok) throw new Error("expected rejection");
    expect(out.error).toBeInstanceOf(BrowserAuthError);
    const authError = out.error as BrowserAuthError;
    expect(authError.code).toBe("oauth_error");
    expect(authError.message).toContain("access_denied");
    expect(authError.message).toContain("https://belfry.belfry.test/apps");
    expect(authError.message).toContain("Direct sign-in URL:");
    const directMatch = authError.message.match(/Direct sign-in URL: (\S+)/);
    expect(directMatch).not.toBeNull();
    const directUrl = new URL(directMatch![1]!);
    expect(directUrl.searchParams.get("prompt")).toBeNull();
    expect(directUrl.searchParams.get("code_challenge_method")).toBe("S256");
    expect(directUrl.searchParams.get("state")).toBeTruthy();

    expect(mock.tokenRequests).toHaveLength(0);
    expect(savedSession().exists()).toBe(false);
  });

  it("binds a requested deterministic callback port and prints the redirect_uri + one-time approval note", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const port = await getFreePort();
    const statuses: string[] = [];
    const { urlPromise, outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      port,
      onStatus: (message) => statuses.push(message),
    });
    const initialUrl = new URL(await urlPromise);
    expect(initialUrl.searchParams.get("redirect_uri")).toBe(
      `http://127.0.0.1:${port}/callback`,
    );

    const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
    expect(authorizeRes.status).toBe(302);
    const callbackRes = await fetch(authorizeRes.headers.get("location")!, {
      redirect: "manual",
    });
    expect(callbackRes.status).toBe(200);
    const out = await outcome;
    expect(out.ok).toBe(true);
    if (!out.ok) throw out.error;
    expect(out.result.redirectUri).toBe(`http://127.0.0.1:${port}/callback`);

    const output = statuses.join("\n");
    expect(output).toContain(`http://127.0.0.1:${port}/callback`);
    expect(output).toContain("approved once");
    expect(output).toContain("https://belfry.belfry.test/apps");
  });

  it("busy requested port falls back cleanly to an ephemeral port and logs the bound port + approval note to stderr", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    // Occupy a port so the flow hits EADDRINUSE.
    const blocker = createServer();
    await new Promise<void>((resolve, reject) => {
      blocker.once("error", reject);
      blocker.listen(0, "127.0.0.1", () => {
        blocker.off("error", reject);
        resolve();
      });
    });
    const blockerAddress = blocker.address();
    const busyPort =
      typeof blockerAddress === "object" && blockerAddress !== null ? blockerAddress.port : 0;
    expect(busyPort).toBeGreaterThan(0);

    const errors: string[] = [];
    const errorSpy = vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
      errors.push(args.map((a) => String(a)).join(" "));
    });
    try {
      const { urlPromise, outcome } = captureFlow({
        domain: "belfry.test",
        belfryOrigin: mock.url,
        port: busyPort,
      });
      const initialUrl = new URL(await urlPromise);
      const redirectUri = initialUrl.searchParams.get("redirect_uri")!;
      const boundUrl = new URL(redirectUri);
      const boundPort = Number(boundUrl.port);
      expect(boundUrl.hostname).toBe("127.0.0.1");
      expect(boundUrl.pathname).toBe("/callback");
      expect(boundPort).toBeGreaterThan(0);
      expect(boundPort).not.toBe(busyPort);

      const authorizeRes = await fetch(initialUrl, { redirect: "manual" });
      expect(authorizeRes.status).toBe(302);
      const callbackRes = await fetch(authorizeRes.headers.get("location")!, {
        redirect: "manual",
      });
      expect(callbackRes.status).toBe(200);
      const out = await outcome;
      expect(out.ok).toBe(true);
      if (!out.ok) throw out.error;
      expect(out.result.redirectUri).toBe(redirectUri);
      expect(savedSession().mode()).toBe(0o600);

      const stderr = errors.join("\n");
      expect(stderr).toContain(`Callback port ${busyPort} is already in use`);
      expect(stderr).toContain(`bound ephemeral port ${boundPort}`);
      expect(stderr).toContain(redirectUri);
      expect(stderr).toContain("one-time approval");
      expect(stderr).toContain("https://belfry.belfry.test/apps");
    } finally {
      errorSpy.mockRestore();
      await new Promise<void>((resolve) => {
        blocker.close(() => resolve());
        blocker.closeAllConnections?.();
      });
    }
  });

  it("times out cleanly with a helpful error and closes the callback server", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const { outcome } = captureFlow({
      domain: "belfry.test",
      belfryOrigin: mock.url,
      port: await getFreePort(),
      timeoutMs: 150,
      onAuthorizeUrl: () => undefined,
    });
    const out = await outcome;
    expect(out.ok).toBe(false);
    if (out.ok) throw new Error("expected timeout rejection");
    expect(out.error).toBeInstanceOf(BrowserAuthError);
    const authError = out.error as BrowserAuthError;
    expect(authError.code).toBe("timeout");
    expect(authError.message).toContain("Timed out");
    expect(authError.message).toContain("https://belfry.belfry.test/apps");
    expect(authError.message).toMatch(/Direct sign-in URL: \S+/);
    expect(savedSession().exists()).toBe(false);
  });
});


// ── CLI-level zero-flag setup/login + --client vscode ─────────────────────────────────────
const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist", "cli.js");

interface CliResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

function cliEnv(extra: Record<string, string | undefined>): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) env[key] = value;
  }
  for (const [key, value] of Object.entries(extra)) {
    if (value === undefined) delete env[key];
    else env[key] = value;
  }
  return env;
}

function runCli(
  args: string[],
  opts: { env?: Record<string, string | undefined>; cwd?: string } = {},
): Promise<CliResult> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd: opts.cwd ?? process.cwd(),
      env: cliEnv(opts.env ?? {}),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on("error", reject);
    child.on("close", (code) => resolvePromise({ code, stdout, stderr }));
  });
}

/** Run `setup --no-browser` and complete the sign-in by hitting the printed authorize URL. */
function runSetupAgainstMock(
  mock: MockBelfry,
  args: string[],
  env: Record<string, string | undefined>,
  cwd?: string,
): Promise<CliResult> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, "setup", ...args], {
      cwd: cwd ?? process.cwd(),
      env: cliEnv(env),
    });
    let stdout = "";
    let stderr = "";
    let completed = false;
    let driven = false;
    let timer: NodeJS.Timeout | undefined;
    const finish = (code: number | null) => {
      if (completed) return;
      completed = true;
      if (timer) clearTimeout(timer);
      resolvePromise({ code, stdout, stderr });
    };
    timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(null);
    }, 15_000);
    const maybeAuthorize = () => {
      if (driven) return;
      const match = stdout.match(/Open this URL in a browser:\n(\S+)/);
      if (!match || !match[1]) return;
      driven = true;
      const url = match[1];
      void (async () => {
        try {
          const authorizeRes = await fetch(url, { redirect: "manual" });
          const callbackUrl = authorizeRes.headers.get("location");
          if (!callbackUrl) throw new Error(`No callback redirect (HTTP ${authorizeRes.status})`);
          const callbackRes = await fetch(callbackUrl, { redirect: "manual" });
          await callbackRes.text();
        } catch (error) {
          child.kill("SIGKILL");
          reject(
            new Error(
              `failed driving authorize for ${url}: ${(error as Error).message}\nstdout:\n${stdout}\nstderr:\n${stderr}`,
            ),
          );
        }
      })();
    };
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
      maybeAuthorize();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.on("error", reject);
    child.on("close", (code) => finish(code));
  });
}

describe("CLI zero-flag setup/login and vscode client", () => {
  it("setup without --belfry uses valleyofthecommons.com against a mock origin override", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const port = await getFreePort();
    const result = await runSetupAgainstMock(
      mock,
      ["--no-browser", "--client", "none", "--port", String(port)],
      {
        OPENBELFRY_SESSION_PATH: process.env.OPENBELFRY_SESSION_PATH,
        OPENBELFRY_DOMAIN: undefined,
        OPENBELFRY_ORIGIN: mock.url,
      },
    );
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout).toContain("Signed in to valleyofthecommons.com");
    const saved = savedSession().json();
    expect(saved.domain).toBe("valleyofthecommons.com");
    expect(saved.pubkey).toBe(PUBKEY);
  }, 20_000);

  it("login without --belfry uses valleyofthecommons.com (headless against mock)", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const result = await runCli(
      ["login", "--token", "headless-token", "--pubkey", PUBKEY],
      {
        env: {
          OPENBELFRY_SESSION_PATH: process.env.OPENBELFRY_SESSION_PATH,
          OPENBELFRY_DOMAIN: undefined,
          OPENBELFRY_ORIGIN: mock.url,
        },
      },
    );
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout).toContain("valleyofthecommons.com");
    const saved = savedSession().json();
    expect(saved.domain).toBe("valleyofthecommons.com");
    expect(saved.mode).toBe("headless");
  }, 20_000);

  it("--client vscode prints valid JSON with servers.openbelfry.type === stdio", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const port = await getFreePort();
    const result = await runSetupAgainstMock(
      mock,
      ["--no-browser", "--client", "vscode", "--port", String(port)],
      {
        OPENBELFRY_SESSION_PATH: process.env.OPENBELFRY_SESSION_PATH,
        OPENBELFRY_DOMAIN: undefined,
        OPENBELFRY_ORIGIN: mock.url,
      },
    );
    expect(result.code, result.stderr).toBe(0);
    const start = result.stdout.indexOf('{\n  "servers"');
    expect(start).toBeGreaterThanOrEqual(0);
    const end = result.stdout.lastIndexOf("}") + 1;
    const parsed = JSON.parse(result.stdout.slice(start, end)) as {
      servers: { openbelfry: { type: string; command: string; args: string[] } };
    };
    expect(parsed.servers.openbelfry.type).toBe("stdio");
    expect(parsed.servers.openbelfry.command).toBe("node");
    expect(parsed.servers.openbelfry.args[0]).toMatch(/dist[\\/]cli\.js$/);
  }, 20_000);

  it("--client vscode --write-config writes .vscode/mcp.json and merges existing servers", async () => {
    const mock = await startMockBelfry("notLoggedIn");
    activeMocks.push(mock);
    const cwd = mkdtempSync(join(tmpdir(), "openbelfry-vscode-"));
    mkdirSync(join(cwd, ".vscode"), { recursive: true });
    writeFileSync(
      join(cwd, ".vscode", "mcp.json"),
      JSON.stringify({ servers: { other: { command: "node", args: ["other.js"] } } }, null, 2),
    );
    const port = await getFreePort();
    const result = await runSetupAgainstMock(
      mock,
      ["--no-browser", "--client", "vscode", "--write-config", "--port", String(port)],
      {
        OPENBELFRY_SESSION_PATH: process.env.OPENBELFRY_SESSION_PATH,
        OPENBELFRY_DOMAIN: undefined,
        OPENBELFRY_ORIGIN: mock.url,
      },
      cwd,
    );
    expect(result.code, result.stderr).toBe(0);
    const config = JSON.parse(readFileSync(join(cwd, ".vscode", "mcp.json"), "utf8")) as {
      servers: Record<string, { type?: string; command?: string; args?: string[] }>;
    };
    expect(config.servers.other?.command).toBe("node");
    expect(config.servers.openbelfry?.type).toBe("stdio");
    expect(config.servers.openbelfry?.command).toBe("node");
    expect(config.servers.openbelfry?.args?.[0]).toMatch(/dist[\\/]cli\.js$/);
  }, 20_000);
});
