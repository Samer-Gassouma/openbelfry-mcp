import { afterEach, describe, expect, it } from "vitest";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createServer, type Server } from "node:http";
import { mkdtempSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { hexToNpub } from "../src/utils/nostr.js";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(TEST_DIR, "..");
const CLI_PATH = resolve(PROJECT_ROOT, "dist", "cli.js");

const PUBKEY = "a1".repeat(32);
const OTHER_PUBKEY = "b2".repeat(32);
const UNKNOWN_PUBKEY = "c3".repeat(32);
const NPUB = hexToNpub(PUBKEY)!;
const TOKEN = "mock-access-token-do-not-print";
const APP_NAME_QUOTED = 'Belfry Chat, "Test"';

const TOOL_NAMES = [
  "check_pass",
  "connect_belfry",
  "export_data_csv",
  "get_api_endpoints",
  "get_architecture",
  "get_auth_flow",
  "get_feature_recipe",
  "get_repo_map",
  "search_docs",
  "whoami",
];

function envWith(overrides: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value !== undefined) out[key] = value;
  }
  return { ...out, ...overrides };
}

function tempSessionPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "openbelfry-mcp-test-"));
  return join(dir, "session.json");
}

function writeSessionFile(path: string, session: Record<string, unknown>): void {
  writeFileSync(path, JSON.stringify(session, null, 2), { mode: 0o600 });
}

interface ToolResultLike {
  content?: unknown;
  isError?: boolean;
}

function textOf(result: unknown): string {
  const content = (result as ToolResultLike).content;
  if (!Array.isArray(content)) return "";
  return content
    .map((part) => {
      if (typeof part === "object" && part !== null && (part as { type?: string }).type === "text") {
        return String((part as { text?: unknown }).text ?? "");
      }
      return "";
    })
    .filter(Boolean)
    .join("\n");
}

async function withClient<T>(
  sessionPath: string,
  fn: (client: Client) => Promise<T>,
  extraEnv: Record<string, string> = {},
): Promise<T> {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [CLI_PATH],
    cwd: PROJECT_ROOT,
    env: envWith({ OPENBELFRY_SESSION_PATH: sessionPath, ...extraEnv }),
    stderr: "pipe",
  });
  let stderr = "";
  transport.stderr?.on("data", (chunk: Buffer) => {
    stderr += chunk.toString();
  });
  const client = new Client({ name: "openbelfry-mcp-tests", version: "1.0.0" });
  try {
    await client.connect(transport);
    return await fn(client);
  } catch (error) {
    throw new Error(`${(error as Error).message}\n--- MCP server stderr ---\n${stderr}`);
  } finally {
    await client.close().catch(() => undefined);
  }
}

interface MockBelfry {
  url: string;
  requests: Array<{ method: string; path: string; authorization?: string }>;
  close: () => Promise<void>;
}

async function startMockBelfry(): Promise<MockBelfry> {
  const requests: MockBelfry["requests"] = [];
  let baseUrl = "";
  const readBody = async (req: import("node:http").IncomingMessage): Promise<string> => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    return Buffer.concat(chunks).toString("utf8");
  };
  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const auth = req.headers.authorization;
    requests.push({ method: req.method ?? "", path: url.pathname, authorization: auth });
    res.setHeader("Content-Type", "application/json");
    const send = (status: number, body: unknown) => {
      res.statusCode = status;
      res.end(JSON.stringify(body));
    };

    if (url.pathname === "/.well-known/belfry.json") {
      send(200, {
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
          connect: {
            authorize: `${baseUrl}/connect/authorize`,
            token: `${baseUrl}/connect/token`,
            logout: `${baseUrl}/connect/logout`,
          },
          sessions: { api: `${baseUrl}/api/v1/session` },
        },
      });
      return;
    }
    if (url.pathname === "/.well-known/nostr.json") {
      const name = (url.searchParams.get("name") ?? "").toLowerCase();
      const names = name === "avery" ? { avery: PUBKEY } : {};
      send(200, { names, relays: { [PUBKEY]: ["wss://relay.belfry.test"] } });
      return;
    }
    if (url.pathname === "/api/oauth/revoke" && req.method === "POST") {
      await readBody(req);
      send(200, {});
      return;
    }
    if (url.pathname.startsWith("/api/")) {
      if (auth !== `Bearer ${TOKEN}`) {
        send(401, { error: "unauthorized", message: "Bearer token required" });
        return;
      }
    }
    if (url.pathname === "/api/v1/me" && req.method === "GET") {
      send(200, {
        pubkey: PUBKEY,
        npub: NPUB,
        member: true,
        steward: false,
        nip05: "avery@belfry.test",
        email: "avery@example.org",
        passes: [
          {
            id: 7,
            state: "active",
            tier: "member",
            date_start: "2026-01-01",
            date_end: "2099-12-31",
            payment: "paid",
            tokens: 50,
          },
        ],
      });
      return;
    }
    if (url.pathname === "/api/v1/whois" && req.method === "POST") {
      const body = JSON.parse((await readBody(req)) || "{}") as { pubkeys?: string[] };
      const requested = Array.isArray(body.pubkeys) ? body.pubkeys : [];
      const known: Record<string, string> = { [OTHER_PUBKEY]: "guest" };
      const people: Record<string, string> = {};
      for (const key of requested) {
        if (known[key]) people[key] = known[key]!;
      }
      send(200, {
        people,
        roles: {},
        testers: [],
        agent_names: {},
        agents_run: [],
        agents_run_models: {},
        tags: {},
      });
      return;
    }
    if (url.pathname === "/api/v1/me/sessions" && req.method === "GET") {
      send(200, {
        sessions: [
          {
            application_name: APP_NAME_QUOTED,
            redirect_origin: "https://chat.belfry.test",
            bunker_pubkey: "22".repeat(32),
            client_pubkey: "33".repeat(32),
            created_at: "2026-12-01T00:00:00Z",
            last_activity: "2026-12-21T00:00:00Z",
            activity_count: 12,
          },
        ],
      });
      return;
    }
    send(404, { error: "not_found", message: "No such test endpoint" });
  });
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolveListen();
    });
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  baseUrl = `http://127.0.0.1:${port}`;
  return {
    url: baseUrl,
    requests,
    close: () =>
      new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections?.();
      }),
  };
}

function mockSession(url: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 1,
    domain: "belfry.test",
    belfryOrigin: url,
    apiBaseUrl: `${url}/api/v1`,
    mode: "oauth",
    pubkey: PUBKEY,
    npub: NPUB,
    nip05: "avery@belfry.test",
    accessToken: TOKEN,
    tokenType: "Bearer",
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    createdAt: new Date().toISOString(),
    revokeUrl: `${url}/api/oauth/revoke`,
    ...overrides,
  };
}

const activeSockets: MockBelfry[] = [];
afterEach(async () => {
  while (activeSockets.length > 0) {
    const mock = activeSockets.pop();
    await mock?.close();
  }
});

describe("MCP protocol over stdio (real built server)", () => {
  it("registers all 10 tools with schemas", async () => {
    const sessionPath = tempSessionPath();
    await withClient(sessionPath, async (client) => {
      const listed = await client.listTools();
      const names = listed.tools.map((t) => t.name).sort();
      expect(names).toEqual(TOOL_NAMES);
      for (const tool of listed.tools) {
        expect(tool.description && tool.description.length > 10).toBe(true);
        expect(tool.inputSchema).toBeTruthy();
        expect(tool.inputSchema.type).toBe("object");
      }
    });
  });

  it("returns non-empty grounded outputs for every context tool", async () => {
    const sessionPath = tempSessionPath();
    await withClient(sessionPath, async (client) => {
      // get_architecture
      const arch = await client.callTool({ name: "get_architecture", arguments: {} });
      expect(arch.isError).toBeFalsy();
      const archText = textOf(arch);
      expect(archText).toContain("belfry.<domain>");
      expect(archText).toContain("wss://bunker.<domain>");
      expect(archText).toContain("format 3");
      expect(archText).toContain("NIP-98");
      expect(archText).toContain("NIP-46");
      expect(archText).toContain("8100");
      expect(archText).toContain("server/infra/proxy/Caddyfile");

      // get_repo_map
      const allMaps = await client.callTool({ name: "get_repo_map", arguments: {} });
      expect(allMaps.isError).toBeFalsy();
      const allMapsText = textOf(allMaps);
      for (const repo of ["server", "chat", "signer", "onboarding", "infra"]) {
        expect(allMapsText).toContain(`# Repo map: ${repo}`);
      }
      const onboardingMap = await client.callTool({
        name: "get_repo_map",
        arguments: { repo: "onboarding" },
      });
      expect(onboardingMap.isError).toBeFalsy();
      const onboardingText = textOf(onboardingMap);
      expect(onboardingText).toContain("connect.py");
      expect(onboardingText).toContain("discovery.py");
      expect(onboardingText).toContain("guardrails.py");
      expect(onboardingText).toContain("whois.py");

      // get_auth_flow
      const authFlow = await client.callTool({ name: "get_auth_flow", arguments: {} });
      expect(authFlow.isError).toBeFalsy();
      const authText = textOf(authFlow);
      expect(authText).toContain("code_challenge_method=S256");
      expect(authText).toContain("/connect/token");
      expect(authText).toContain("api/oauth/token");
      expect(authText).toContain("localhost:3000");
      expect(authText).toContain("bunker_url");
      expect(authText.toLowerCase()).toContain("admin");
      expect(authText).toContain("8550");

      // get_api_endpoints
      const endpoints = await client.callTool({ name: "get_api_endpoints", arguments: {} });
      expect(endpoints.isError).toBeFalsy();
      const endpointsText = textOf(endpoints);
      expect(endpointsText).toContain("/api/me");
      expect(endpointsText).toContain("/api/whois");
      expect(endpointsText).toContain("NIP-98");
      expect(endpointsText).toContain("/connect/token");
      const guardrail = await client.callTool({
        name: "get_api_endpoints",
        arguments: { service: "guardrail" },
      });
      const guardrailText = textOf(guardrail);
      expect(guardrailText).toContain("/api/v1/guardrail/");
      expect(guardrailText).toContain("owners/{pubkey}");
      const connectOnly = await client.callTool({
        name: "get_api_endpoints",
        arguments: { service: "connect" },
      });
      const connectText = textOf(connectOnly);
      expect(connectText).toContain("/connect/authorize");
      expect(connectText).toContain("/connect/token");
      const none = await client.callTool({
        name: "get_api_endpoints",
        arguments: { service: "no-such-service-xyz" },
      });
      expect(textOf(none)).toContain("No endpoints match");

      // search_docs (BM25, compact excerpts)
      const search = await client.callTool({
        name: "search_docs",
        arguments: { query: "encrypted conversation key format 3", limit: 3 },
      });
      expect(search.isError).toBeFalsy();
      const searchText = textOf(search);
      expect(searchText).toContain("server/docs/");
      expect(searchText).toMatch(/score \d+\.\d{3}/);
      expect(searchText.length).toBeLessThan(3000);
      const signinSearch = await client.callTool({
        name: "search_docs",
        arguments: { query: "Sign in with Belfry PKCE S256", limit: 5 },
      });
      const signinText = textOf(signinSearch);
      expect(signinText.toLowerCase()).toContain("pkce");
      expect(signinText).toContain("score");

      // get_feature_recipe for all 4 tasks
      const recipeChecks: Array<[string, string[]]> = [
        ["add-onboarding-endpoint", ["app.py", "pytest", "belfry_onboarding"]],
        ["add-chat-tab", ["src/ui/App.tsx", "npm run typecheck"]],
        ["integrate-belfry-signin", ["code_challenge", "bunker_url", "admin"]],
        ["export-csv", ["src/utils/csv.ts", "RFC 4180"]],
      ];
      for (const [task, needles] of recipeChecks) {
        const recipe = await client.callTool({
          name: "get_feature_recipe",
          arguments: { task },
        });
        expect(recipe.isError).toBeFalsy();
        const text = textOf(recipe);
        expect(text.length).toBeGreaterThan(100);
        for (const needle of needles) expect(text).toContain(needle);
      }
    });
  }, 30_000);

  it("fails closed for authenticated tools without a session", async () => {
    const sessionPath = tempSessionPath(); // file is never created
    await withClient(sessionPath, async (client) => {
      for (const [name, args] of [
        ["whoami", {}],
        ["check_pass", {}],
        ["export_data_csv", { dataset: "summary" }],
      ] as const) {
        const result = await client.callTool({ name, arguments: { ...args } });
        expect(result.isError).toBe(true);
        const text = textOf(result);
        expect(text).toContain("openbelfry-mcp setup");
        expect(text).toContain("Not signed in");
      }
    });
  }, 20_000);

  it("fails closed for an expired session", async () => {
    const sessionPath = tempSessionPath();
    writeSessionFile(
      sessionPath,
      mockSession("http://127.0.0.1:1", {
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      }),
    );
    await withClient(sessionPath, async (client) => {
      const result = await client.callTool({ name: "whoami", arguments: {} });
      expect(result.isError).toBe(true);
      const text = textOf(result);
      expect(text).toContain("expired");
      expect(text).toContain("openbelfry-mcp setup");
    });
  }, 20_000);

  it("authenticated tools succeed against a mock Belfry with a session file", async () => {
    const mock = await startMockBelfry();
    activeSockets.push(mock);
    const sessionPath = tempSessionPath();
    writeSessionFile(sessionPath, mockSession(mock.url));

    await withClient(sessionPath, async (client) => {
      // whoami
      const whoRes = await client.callTool({ name: "whoami", arguments: {} });
      expect(whoRes.isError).toBeFalsy();
      const who = JSON.parse(textOf(whoRes)) as Record<string, unknown>;
      expect(who.domain).toBe("belfry.test");
      expect(who.pubkey).toBe(PUBKEY);
      expect(who.npub).toBe(NPUB);
      expect(who.mode).toBe("oauth");
      expect(who.nip05).toBe("avery@belfry.test");
      expect(who.email).toBe("avery@example.org");
      expect(who.member).toBe(true);
      expect(who.steward).toBe(false);
      expect(who.active_pass).toBe(true);
      expect(Array.isArray(who.passes)).toBe(true);
      expect((who.passes as Array<Record<string, unknown>>)[0]).toMatchObject({
        id: 7,
        state: "active",
        tier: "member",
        tokens: 50,
      });
      expect((who.profile as Record<string, unknown>).nip05).toBe("avery@belfry.test");
      expect((who.profile as Record<string, unknown>).pubkey).toBe(PUBKEY);
      expect((who.belfry as Record<string, unknown>).name).toBe("Test Belfry");
      expect((who.belfry as Record<string, unknown>).encrypted_format).toBe(3);

      // check_pass self
      const selfPassRes = await client.callTool({ name: "check_pass", arguments: {} });
      expect(selfPassRes.isError).toBeFalsy();
      const selfPass = JSON.parse(textOf(selfPassRes)) as Record<string, unknown>;
      expect(selfPass.pubkey).toBe(PUBKEY);
      expect(selfPass.active).toBe(true);
      expect(selfPass.kind).toBe("member");
      expect(selfPass.source).toBe("/api/v1/me");

      // check_pass other key via /api/v1/whois
      const otherRes = await client.callTool({
        name: "check_pass",
        arguments: { pubkey: OTHER_PUBKEY },
      });
      expect(otherRes.isError).toBeFalsy();
      const other = JSON.parse(textOf(otherRes)) as Record<string, unknown>;
      expect(other.pubkey).toBe(OTHER_PUBKEY);
      expect(other.active).toBe(true);
      expect(other.kind).toBe("guest");
      expect(other.source).toBe("/api/v1/whois");

      const unknownRes = await client.callTool({
        name: "check_pass",
        arguments: { pubkey: UNKNOWN_PUBKEY },
      });
      expect(unknownRes.isError).toBeFalsy();
      const unknown = JSON.parse(textOf(unknownRes)) as Record<string, unknown>;
      expect(unknown.active).toBe(false);
      expect(unknown.kind).toBeNull();

      // export_data_csv: summary
      const summaryRes = await client.callTool({
        name: "export_data_csv",
        arguments: { dataset: "summary" },
      });
      expect(summaryRes.isError).toBeFalsy();
      const summaryCsv = textOf(summaryRes);
      expect(summaryCsv).toBe(
        "domain,pubkey,npub,auth_mode,nip05,member,steward,active_pass,pass_count,session_count\r\n" +
          `belfry.test,${PUBKEY},${NPUB},oauth,avery@belfry.test,true,false,true,1,1\r\n`,
      );

      // export_data_csv: profile
      const profileRes = await client.callTool({
        name: "export_data_csv",
        arguments: { dataset: "profile" },
      });
      expect(profileRes.isError).toBeFalsy();
      const profileCsv = textOf(profileRes);
      expect(profileCsv).toBe(
        "domain,pubkey,npub,auth_mode,nip05,email,member,steward,active_pass,pass_count\r\n" +
          `belfry.test,${PUBKEY},${NPUB},oauth,avery@belfry.test,avery@example.org,true,false,true,1\r\n`,
      );

      // export_data_csv: passes
      const passesRes = await client.callTool({
        name: "export_data_csv",
        arguments: { dataset: "passes" },
      });
      expect(passesRes.isError).toBeFalsy();
      expect(textOf(passesRes)).toBe(
        "id,state,tier,date_start,date_end,payment,tokens\r\n" +
          "7,active,member,2026-01-01,2099-12-31,paid,50\r\n",
      );

      // export_data_csv: sessions (RFC 4180 quoting of comma + quotes in app name)
      const sessionsRes = await client.callTool({
        name: "export_data_csv",
        arguments: { dataset: "sessions" },
      });
      expect(sessionsRes.isError).toBeFalsy();
      expect(textOf(sessionsRes)).toBe(
        "application_name,redirect_origin,bunker_pubkey,client_pubkey,created_at,last_activity,activity_count\r\n" +
          `"Belfry Chat, ""Test""",https://chat.belfry.test,${"22".repeat(32)},${"33".repeat(32)},2026-12-01T00:00:00Z,2026-12-21T00:00:00Z,12\r\n`,
      );
    });

    // The mock saw authenticated requests with the session's Bearer token.
    const meRequests = mock.requests.filter((r) => r.path === "/api/v1/me");
    expect(meRequests.length).toBeGreaterThan(0);
    expect(meRequests.every((r) => r.authorization === `Bearer ${TOKEN}`)).toBe(true);
  }, 30_000);

  it("connect_belfry returns setup guidance when unauthenticated and session info when authenticated", async () => {
    // Unauthenticated: structured guidance, no blocking, no error.
    const noSessionPath = tempSessionPath();
    await withClient(noSessionPath, async (client) => {
      const result = await client.callTool({
        name: "connect_belfry",
        arguments: { domain: "example.org" },
      });
      expect(result.isError).toBeFalsy();
      const body = JSON.parse(textOf(result)) as Record<string, unknown>;
      expect(body.authenticated).toBe(false);
      expect(body.domain).toBe("example.org");
      expect(body.mode).toBe("connect");
      expect(body.command).toBe("openbelfry-mcp setup --belfry example.org");
      expect(body.authorizeUrl).toBe("https://belfry.example.org/connect/authorize");
      expect(body.approvalUrl).toBe("https://belfry.example.org/apps");
      expect(Array.isArray(body.instructions)).toBe(true);
      expect((body.instructions as string[]).join("\n")).toContain(
        "openbelfry-mcp setup --belfry example.org",
      );

      const oauth = await client.callTool({
        name: "connect_belfry",
        arguments: { domain: "example.org", mode: "oauth" },
      });
      expect(oauth.isError).toBeFalsy();
      const oauthBody = JSON.parse(textOf(oauth)) as Record<string, unknown>;
      expect(oauthBody.authorizeUrl).toBe("https://apps.example.org/api/oauth/authorize");
    });

    // No domain argument: defaults to valleyofthecommons.com and zero-flag setup guidance.
    await withClient(
      tempSessionPath(),
      async (client) => {
        const result = await client.callTool({ name: "connect_belfry", arguments: {} });
        expect(result.isError).toBeFalsy();
        const body = JSON.parse(textOf(result)) as Record<string, unknown>;
        expect(body.authenticated).toBe(false);
        expect(body.domain).toBe("valleyofthecommons.com");
        expect(body.command).toBe("openbelfry-mcp setup");
        expect(body.authorizeUrl).toBe(
          "https://belfry.valleyofthecommons.com/connect/authorize",
        );
        expect(body.approvalUrl).toBe("https://belfry.valleyofthecommons.com/apps");
        const instructions = (body.instructions as string[]).join("\n");
        expect(instructions).toContain("openbelfry-mcp setup");
        expect(instructions).toContain("--belfry");
        expect(instructions).toContain("self-hosted");
      },
      { OPENBELFRY_DOMAIN: "" },
    );

    // Authenticated: returns session summary.
    const sessionPath = tempSessionPath();
    const session = mockSession("http://127.0.0.1:1");
    writeSessionFile(sessionPath, session);
    await withClient(sessionPath, async (client) => {
      const result = await client.callTool({ name: "connect_belfry", arguments: {} });
      expect(result.isError).toBeFalsy();
      const body = JSON.parse(textOf(result)) as Record<string, unknown>;
      expect(body.authenticated).toBe(true);
      expect(body.domain).toBe("belfry.test");
      expect(body.pubkey).toBe(PUBKEY);
      expect(body.npub).toBe(NPUB);
      expect(body.mode).toBe("oauth");
      expect(body.expiresAt).toBe(session.expiresAt);
    });
  }, 20_000);

  it("status hides secrets and logout revokes + removes the session", async () => {
    const mock = await startMockBelfry();
    activeSockets.push(mock);
    const sessionPath = tempSessionPath();
    writeSessionFile(sessionPath, mockSession(mock.url));
    const env = envWith({ OPENBELFRY_SESSION_PATH: sessionPath });

    // Use async execFile: spawnSync would block this process's event loop, so the mock
    // HTTP server in this same process could never answer the CLI's revoke request.
    const execFileAsync = promisify(execFile);
    const status = await execFileAsync(process.execPath, [CLI_PATH, "status"], {
      cwd: PROJECT_ROOT,
      env,
      encoding: "utf8",
    });
    expect(status.stdout).toContain("Signed in: yes");
    expect(status.stdout).toContain("Domain: belfry.test");
    expect(status.stdout).toContain("Mode: oauth");
    expect(status.stdout).toContain(`Pubkey: ${PUBKEY}`);
    expect(status.stdout).toContain("Expires:");
    expect(status.stdout).not.toContain(TOKEN);

    const logout = await execFileAsync(process.execPath, [CLI_PATH, "logout"], {
      cwd: PROJECT_ROOT,
      env,
      encoding: "utf8",
    });
    expect(logout.stdout).toContain("Token revoked at the belfry.");
    expect(existsSync(sessionPath)).toBe(false);
    expect(mock.requests.some((r) => r.path === "/api/oauth/revoke" && r.method === "POST")).toBe(
      true,
    );
  }, 20_000);
});
