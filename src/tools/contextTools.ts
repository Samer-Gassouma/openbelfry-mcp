/** Six low-token context tools grounded in data/index.json. */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { Bm25Index, formatSearchHits, loadIndex } from "../index/loader.js";
import type { ArchitectureInfo, EndpointInfo, IndexData, Recipe } from "../index/schema.js";

export interface TextToolResult {
  [key: string]: unknown;
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
}

export function ok(text: string): TextToolResult {
  return { content: [{ type: "text", text }] };
}

export function fail(text: string): TextToolResult {
  return { content: [{ type: "text", text }], isError: true };
}

function formatArchitecture(arch: ArchitectureInfo): string {
  const lines: string[] = [];
  lines.push("# OpenBelfry architecture");
  lines.push("");
  lines.push(arch.summary);
  lines.push("");
  lines.push("## Stack");
  for (const item of arch.stack) lines.push(`- ${item}`);
  lines.push("");
  lines.push("## Components");
  for (const c of arch.components) {
    lines.push(`### ${c.name} (\`${c.service}\`)`);
    if (c.host) lines.push(`- host: ${c.host}`);
    if (c.port) lines.push(`- port: ${c.port}`);
    lines.push(`- ${c.description}`);
    lines.push(`- source: ${c.source}`);
  }
  lines.push("");
  lines.push("## Subdomains (from server/infra/proxy/Caddyfile)");
  lines.push("| Host | Reverse proxy target | Purpose |");
  lines.push("| --- | --- | --- |");
  for (const s of arch.subdomains) {
    lines.push(`| \`${s.host}\` | ${s.targets.join(", ") || "—"} | ${s.purpose} |`);
  }
  lines.push("");
  lines.push("## Authentication & sign-in");
  const signIn = arch.auth.sign_in as Record<string, unknown>;
  for (const [key, value] of Object.entries(signIn)) {
    if (Array.isArray(value)) lines.push(`- ${key}: ${value.join(", ")}`);
    else lines.push(`- ${key}: ${String(value)}`);
  }
  lines.push("");
  lines.push("### Sessions (name@domain for apps that cannot redirect)");
  for (const [key, value] of Object.entries(arch.auth.sessions)) {
    lines.push(`- ${key}: ${String(value)}`);
  }
  lines.push("");
  lines.push("### NIP-46 signer sessions");
  for (const [key, value] of Object.entries(arch.auth.nip46)) {
    lines.push(`- ${key}: ${String(value)}`);
  }
  lines.push("");
  lines.push("### NIP-98 (HTTP authorization)");
  for (const [key, value] of Object.entries(arch.auth.nip98)) {
    if (Array.isArray(value)) lines.push(`- ${key}: ${value.join(", ")}`);
    else lines.push(`- ${key}: ${String(value)}`);
  }
  lines.push("");
  lines.push("### Identity & membership");
  for (const [key, value] of Object.entries(arch.auth.identity)) {
    lines.push(`- ${key}: ${String(value)}`);
  }
  lines.push("");
  lines.push("## Encryption (E2EE)");
  for (const [key, value] of Object.entries(arch.encryption)) {
    lines.push(`- ${key}: ${String(value)}`);
  }
  lines.push("");
  lines.push("## Key rules");
  for (const rule of arch.key_rules) lines.push(`- ${rule}`);
  return lines.join("\n");
}

function formatRepoMap(index: IndexData, repo?: string): string {
  const repos = index.repos;
  const selected = repo ? [repo] : Object.keys(repos);
  const lines: string[] = [];
  for (const key of selected) {
    const map = repos[key];
    if (!map) continue;
    lines.push(`# Repo map: ${key}`);
    lines.push(`root: ${map.root}`);
    lines.push(map.description);
    lines.push("");
    for (const entry of map.entries) {
      lines.push(`- \`${entry.path}\` [${entry.kind}] — ${entry.purpose}`);
    }
    lines.push("");
  }
  return lines.join("\n").trim();
}

function getAuthFlowDocument(index: IndexData): string {
  const signIn = index.architecture.auth.sign_in as Record<string, unknown>;
  const sessions = index.architecture.auth.sessions as Record<string, unknown>;
  const nip46 = index.architecture.auth.nip46 as Record<string, unknown>;
  const nip98 = index.architecture.auth.nip98 as Record<string, unknown>;
  return `# Sign in with Belfry — integration spec (grounded in connect.py / appsignin.py / SKILL.md)

## Endpoints

### Primary: belfry.<domain>/connect (OAuth 2.0 code + PKCE S256)
- Authorize: GET ${String(signIn.endpoints_connect)}
- Token: POST belfry.<domain>/connect/token (JSON or form)
- Query: ${String(signIn.authorize_query)}
- Token request: ${String(signIn.token_request)}
- Token response: ${String(signIn.token_response_connect)}
- Revoke/logout: ${String(signIn.logout)}
- Discovery: GET https://<domain>/.well-known/belfry.json -> sign_in.connect {authorize, token, logout} and relays.sign.

### Legacy Keycast shape: apps.<domain>/api/oauth (served by onboarding on SIGNER=belfry)
- GET apps.<domain>/api/oauth/authorize -> 302 to belfry.<domain>/connect/authorize
- POST apps.<domain>/api/oauth/token -> ${String(signIn.token_response_oauth)}
- POST apps.<domain>/api/oauth/revoke {token}
- GET apps.<domain>/api/auth/oidc/logout?return_to=
- POST apps.<domain>/api/nostr (Authorization: Bearer <access_token>, body {method, params})
- Lifetimes: ${String(signIn.token_lifetimes)}
- Errors: {"error": "...", "error_description": "..."} (OAuth) / {"message": "..."} (connect token); codes invalid_grant, app_not_approved, self_custody, client_key_taken, unsupported_grant_type.

## Admin approval (required)
${String(signIn.approval)}

## Steps
1. Discover the belfry: GET https://<domain>/.well-known/belfry.json. Read sign_in.connect (authorize/token/logout) and relays.sign / sign_in.sessions for non-redirect apps.
2. Register your app address with an admin: approval is keyed on the app address = origin of redirect_uri (no query/fragment), e.g. http://localhost:3000. Until approved, a member's sign-in becomes an approval request (Nostr kinds 8550/8551/8552, tags r/client/p); admins approve at belfry.<domain>/apps. Unapproved apps are shown a 403 page and never redirected back.
3. Create PKCE: code_verifier = base64url(48 random bytes) (64 chars, within RFC 7636's 43-128), code_challenge = base64url(SHA-256(ASCII(verifier))), state = random. PKCE S256 is mandatory (challenge >= 43 chars; no "plain").
4. Redirect the browser to authorize?client_id=<app>&redirect_uri=<exact>&state=<state>&code_challenge=<challenge>&code_challenge_method=S256[&prompt=none].
5. The page signs the person in: e-mail address + 6-digit mailed code (10 min, five tries), passkey, or one tap when belfry.<domain> already knows the browser. prompt=none returns error=login_required when the app is approved but nobody is signed in.
6. Callback: verify state; if error=access_denied stop; take code. POST JSON to the token endpoint {grant_type:"authorization_code", code, client_id, redirect_uri, code_verifier}. Codes are single-use within 300s (connect.py CODE_SECONDS), flows within 1800s.
7. Connect mode returns {bunker_url, token_type:"bunker", pubkey, npub}. OAuth mode also returns access_token/refresh_token/expires_in (3600s), pubkey, scope, bunker_url. Refresh with {grant_type:"refresh_token", refresh_token, client_id}; refresh tokens are single-use and rotate; a second use ends the grant.
8. Use the session: NIP-46 (client: "nostr-tools BunkerSigner.fromBunker(sessionSecret, parseBunkerInput(bunker_url))" then connect()) on ${String(nip46.relay)}. The signer binds the connection to the first client key that connects (or to client_pubkey sent in the token request); unclaimed connections expire after 10 minutes. Methods: ${String(nip46.methods)}.
   Or in OAuth mode call POST apps.<domain>/api/nostr with Bearer access_token {method:"get_public_key"|"sign_event"|..., params:[...]} -> {result}. Outside apps cannot have NIP-98 events signed for the belfry's own hosts.
9. Belfry API calls from an app use NIP-98 (${String(nip98.kind)}): Authorization: Nostr <base64(event JSON)>, tags ${String(nip98.tags)}, ${String(nip98.rules)}.
10. Sign out: POST /api/oauth/revoke {token} (or /connect/revoke), forget bunker_url + client key, and send the browser to belfry.<domain>/connect/logout?return_to=<approved app URL>. Never ask for or handle the person's identity key.

## Working Next.js (App Router, TypeScript) localhost snippet

Redirect URI registered/approved as \`http://localhost:3000\` (the origin is the app address).

\`\`\`ts
// app/api/belfry/login/route.ts
import { NextResponse } from "next/server";
import { cookies } from "next/headers";

const BELFRY = process.env.BELFRY_DOMAIN ?? "belfry.example";
const APP_ORIGIN = process.env.APP_ORIGIN ?? "http://localhost:3000";
const CLIENT_ID = "my-local-app";
const REDIRECT_URI = \`\${APP_ORIGIN}/api/belfry/callback\`;
const b64url = (b: Uint8Array) => Buffer.from(b).toString("base64url");

export async function GET() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
  const challenge = b64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const state = b64url(crypto.getRandomValues(new Uint8Array(24)));
  (await cookies()).set("belfry_pkce", JSON.stringify({ verifier, state }), {
    httpOnly: true, sameSite: "lax", path: "/", maxAge: 600,
  });
  const q = new URLSearchParams({
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  return NextResponse.redirect(\`https://\${BELFRY}/connect/authorize?\${q}\`);
}
\`\`\`

\`\`\`ts
// app/api/belfry/callback/route.ts
import { NextRequest, NextResponse } from "next/server";
import { cookies } from "next/headers";

const BELFRY = process.env.BELFRY_DOMAIN ?? "belfry.example";
const APP_ORIGIN = process.env.APP_ORIGIN ?? "http://localhost:3000";
const CLIENT_ID = "my-local-app";
const REDIRECT_URI = \`\${APP_ORIGIN}/api/belfry/callback\`;

export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const err = url.searchParams.get("error");
  if (err) return NextResponse.json({ error: err }, { status: 400 });

  const jar = await cookies();
  const saved = JSON.parse(jar.get("belfry_pkce")?.value ?? "null") as
    | { verifier: string; state: string }
    | null;
  if (!code || !saved || state !== saved.state) {
    return NextResponse.json({ error: "bad_state" }, { status: 400 });
  }
  const res = await fetch(\`https://\${BELFRY}/connect/token\`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code",
      code,
      client_id: CLIENT_ID,
      redirect_uri: REDIRECT_URI,
      code_verifier: saved.verifier,
    }),
  });
  const data = await res.json();
  if (!res.ok) return NextResponse.json(data, { status: res.status });

  jar.delete("belfry_pkce");
  jar.set("belfry_pubkey", data.pubkey ?? "", { httpOnly: true, sameSite: "lax", path: "/" });
  jar.set("belfry_bunker", data.bunker_url ?? "", { httpOnly: true, sameSite: "lax", path: "/" });
  // Next step: connect the bunker_url with a fresh client key (nostr-tools BunkerSigner),
  // or use /api/oauth/token on apps.<domain> when you need a Bearer access_token.
  return NextResponse.redirect(\`\${APP_ORIGIN}/\`);
}
\`\`\`

For the OAuth/Keycast shape, change the two URLs to https://apps.<domain>/api/oauth/authorize
and /api/oauth/token (the authorize endpoint 302s to belfry.<domain>/connect/authorize). The
token answer then also has access_token, refresh_token and expires_in (3600).

## Non-redirect sessions (bots/agents/native)
- ${String(sessions.discovery)}
- ${String(sessions.dm_flow)}
- ${String(sessions.http_flow)}
- ${String(sessions.error_codes)}
`;
}

function formatEndpoints(endpoints: readonly EndpointInfo[], service?: string): string {
  const filter = service?.trim().toLowerCase();
  const filtered = filter
    ? endpoints.filter((e) =>
        [e.service, e.host, e.path, e.auth, e.purpose].some((field) =>
          field.toLowerCase().includes(filter),
        ),
      )
    : endpoints;
  if (filtered.length === 0) {
    const services = [...new Set(endpoints.map((e) => e.service))].sort();
    return `No endpoints match "${service}". Known services/filters: ${services.join(", ")}.`;
  }
  const lines: string[] = [`# Belfry API endpoints (${filtered.length})`];
  for (const e of filtered) {
    lines.push(
      `- ${e.method} ${e.path} — ${e.host} | service: ${e.service} | auth: ${e.auth} | ${e.purpose} | ${e.source}`,
    );
  }
  return lines.join("\n");
}

function formatRecipe(recipe: Recipe): string {
  const lines: string[] = [];
  lines.push(`# ${recipe.title}`);
  lines.push(`task: ${recipe.task}`);
  lines.push(recipe.summary);
  lines.push("");
  lines.push("## Files to touch");
  for (const f of recipe.files) lines.push(`- ${f}`);
  lines.push("");
  lines.push("## Checklist");
  recipe.steps.forEach((step, i) => lines.push(`${i + 1}. ${step}`));
  lines.push("");
  lines.push("## Test commands");
  for (const cmd of recipe.test_commands) lines.push(`- \`${cmd}\``);
  return lines.join("\n");
}

let searchCache: { index: IndexData; bm25: Bm25Index } | null = null;

function getSearchIndex(): { index: IndexData; bm25: Bm25Index } {
  const index = loadIndex();
  if (searchCache && searchCache.index === index) return searchCache;
  searchCache = { index, bm25: new Bm25Index(index.docs) };
  return searchCache;
}

export function registerContextTools(server: McpServer): void {
  server.registerTool(
    "get_architecture",
    {
      title: "Get OpenBelfry architecture",
      description:
        "Concise structured OpenBelfry stack overview: services, subdomains from the Caddyfile, ports, register/signer model, E2EE format 3, NIP-98/NIP-46 auth.",
      annotations: { readOnlyHint: true },
    },
    async () => {
      try {
        const index = loadIndex();
        return ok(formatArchitecture(index.architecture));
      } catch (error) {
        return fail(`get_architecture failed: ${(error as Error).message}`);
      }
    },
  );

  server.registerTool(
    "get_repo_map",
    {
      title: "Get repository map",
      description:
        "Compact curated directory and key-file map for one OpenBelfry repo area (server, chat, signer, onboarding, infra), or all when omitted.",
      inputSchema: z.object({
        repo: z
          .enum(["server", "chat", "signer", "onboarding", "infra"])
          .optional()
          .describe("Repo area to map; omit for all five."),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ repo }) => {
      try {
        const index = loadIndex();
        if (repo && !index.repos[repo]) {
          return fail(
            `Unknown repo "${repo}". Available: ${Object.keys(index.repos).join(", ")}`,
          );
        }
        return ok(formatRepoMap(index, repo));
      } catch (error) {
        return fail(`get_repo_map failed: ${(error as Error).message}`);
      }
    },
  );

  server.registerTool(
    "get_auth_flow",
    {
      title: "Get Sign in with Belfry flow",
      description:
        "Exact step-by-step Sign in with Belfry OAuth 2.0 + PKCE S256 integration spec (belfry.<domain>/connect and apps.<domain>/api/oauth) with a working localhost Next.js/TypeScript snippet and admin approval note.",
      annotations: { readOnlyHint: true },
    },
    async () => {
      try {
        const index = loadIndex();
        return ok(getAuthFlowDocument(index));
      } catch (error) {
        return fail(`get_auth_flow failed: ${(error as Error).message}`);
      }
    },
  );

  server.registerTool(
    "get_api_endpoints",
    {
      title: "Get verified API endpoints",
      description:
        "Verified endpoint list (method, path, host/service, auth requirement, purpose, source) extracted from the OpenBelfry repos. Optional case-insensitive filter by service/host/path/purpose.",
      inputSchema: z.object({
        service: z
          .string()
          .optional()
          .describe('Filter, e.g. "onboarding", "connect", "guardrail", "apps", "signer", "relay".'),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ service }) => {
      try {
        const index = loadIndex();
        return ok(formatEndpoints(index.endpoints, service));
      } catch (error) {
        return fail(`get_api_endpoints failed: ${(error as Error).message}`);
      }
    },
  );

  server.registerTool(
    "search_docs",
    {
      title: "Search OpenBelfry docs",
      description:
        "Fast local BM25 search over the structured OpenBelfry docs index; returns only compact excerpts (file path, heading, score, <=240-char excerpt) to minimize tokens.",
      inputSchema: z.object({
        query: z.string().min(1).describe("Keywords to search for."),
        limit: z
          .number()
          .int()
          .min(1)
          .max(20)
          .optional()
          .describe("Max results (default 5)."),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ query, limit }) => {
      try {
        const { bm25 } = getSearchIndex();
        const hits = bm25.search(query, limit ?? 5, 240);
        return ok(formatSearchHits(hits));
      } catch (error) {
        return fail(`search_docs failed: ${(error as Error).message}`);
      }
    },
  );

  server.registerTool(
    "get_feature_recipe",
    {
      title: "Get feature implementation recipe",
      description:
        "Exact files to touch, step-by-step checklist and test commands for a common OpenBelfry task.",
      inputSchema: z.object({
        task: z
          .enum(["add-onboarding-endpoint", "add-chat-tab", "integrate-belfry-signin", "export-csv"])
          .describe("Recipe task id."),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ task }) => {
      try {
        const index = loadIndex();
        const recipe = index.recipes.find((r) => r.task === task);
        if (!recipe) return fail(`No recipe found for task "${task}".`);
        return ok(formatRecipe(recipe));
      } catch (error) {
        return fail(`get_feature_recipe failed: ${(error as Error).message}`);
      }
    },
  );
}
