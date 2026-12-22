/** Belfry authentication tools: connect_belfry guidance + three strictly fail-closed tools. */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  AuthError,
  hasCredentials,
  isExpired,
  loadSession,
  normalizeBelfryInput,
  requireSession,
  resolveBelfryDomain,
  sessionPath,
  setupCommand,
  type BelfrySession,
} from "../auth/session.js";
import { BelfryClient, BelfryError } from "../auth/belfryClient.js";
import { serializeCsv } from "../utils/csv.js";
import { fail, ok, type TextToolResult } from "./contextTools.js";

function authErrorResult(error: unknown): TextToolResult {
  if (error instanceof AuthError) {
    const hint = error.message.includes("openbelfry-mcp setup")
      ? error.message
      : `${error.message} Run: ${setupCommand()}`;
    return fail(`Unauthorized: ${hint}`);
  }
  if (error instanceof BelfryError) {
    const status = error.status ? ` (HTTP ${error.status})` : "";
    return fail(`Belfry request failed${status}: ${error.message}`);
  }
  return fail(`Error: ${(error as Error).message}`);
}

function clientFromSession(session: BelfrySession): BelfryClient {
  return new BelfryClient(session);
}

function isLocalOrigin(origin: string): boolean {
  return /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:|\/|$)/i.test(origin);
}

function setupGuidance(
  requestedDomain: string | undefined,
  requestedMode: "connect" | "oauth" | undefined,
  session: BelfrySession | null,
  reason: string,
): Record<string, unknown> {
  const mode: "connect" | "oauth" =
    requestedMode ?? (session?.mode === "oauth" ? "oauth" : "connect");
  const rawDomain = requestedDomain?.trim() || session?.domain || resolveBelfryDomain();
  let domain = rawDomain;
  let origin = `https://${rawDomain}`;
  try {
    const normalized = normalizeBelfryInput(rawDomain);
    domain = normalized.domain;
    origin = normalized.origin;
  } catch {
    // keep raw values; the command still instructs the user what to pass.
  }
  const local = isLocalOrigin(origin);
  const belfryBase = local ? origin : `https://belfry.${domain}`;
  const appsBase = local ? origin : `https://apps.${domain}`;
  const authorizeUrl =
    mode === "oauth"
      ? `${appsBase}/api/oauth/authorize`
      : `${belfryBase}/connect/authorize`;
  const approvalUrl = /^(localhost|127\.|\[::1\]|::1)/i.test(domain)
    ? `${origin}/apps`
    : `https://belfry.${domain}/apps`;
  const command = setupCommand(requestedDomain?.trim() || session?.domain);
  return {
    authenticated: false,
    reason,
    domain,
    mode,
    command,
    authorizeUrl,
    approvalUrl,
    sessionPath: sessionPath(),
    instructions: [
      `Run in a terminal: ${command}`,
      "The setup command opens a browser. If this browser is already signed in to Belfry it completes silently (prompt=none); otherwise the browser is redirected straight to Belfry's interactive sign-in page.",
      "Use --belfry <domain> only as an optional override for a self-hosted or local belfry (the default is valleyofthecommons.com, or OPENBELFRY_DOMAIN).",
      "Do not call authenticated tools until setup finishes; they fail closed while unauthenticated.",
      `If this is a new app, an admin may need to approve it at ${approvalUrl}.`,
    ],
  };
}

const SESSION_COLUMNS = [
  "application_name",
  "redirect_origin",
  "bunker_pubkey",
  "client_pubkey",
  "created_at",
  "last_activity",
  "activity_count",
] as const;

const PASS_COLUMNS = ["id", "state", "tier", "date_start", "date_end", "payment", "tokens"] as const;

export function registerAuthTools(server: McpServer): void {
  server.registerTool(
    "connect_belfry",
    {
      title: "Connect to Belfry",
      description:
        "Check whether this MCP server already has a valid Belfry session. If authenticated, returns domain/pubkey/npub/mode/expiresAt. Otherwise returns structured, non-blocking setup instructions with the exact `openbelfry-mcp setup` command and Belfry authorize endpoint URL.",
      inputSchema: z.object({
        domain: z
          .string()
          .optional()
          .describe("Optional Belfry domain (or https:// URL) to sign in to (default: valleyofthecommons.com, or OPENBELFRY_DOMAIN)."),
        mode: z
          .enum(["connect", "oauth"])
          .optional()
          .describe("Auth mode: connect (default) or oauth."),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ domain, mode }) => {
      try {
        let session: BelfrySession | null = null;
        let loadError: string | null = null;
        try {
          session = loadSession();
        } catch (error) {
          loadError = (error as Error).message;
        }
        if (session && !isExpired(session) && hasCredentials(session)) {
          return ok(
            JSON.stringify(
              {
                authenticated: true,
                domain: session.domain,
                pubkey: session.pubkey ?? null,
                npub: session.npub ?? null,
                mode: session.mode,
                expiresAt: session.expiresAt ?? null,
              },
              null,
              2,
            ),
          );
        }
        let reason: string;
        if (loadError) reason = loadError;
        else if (!session) reason = "No local Belfry session file found.";
        else if (isExpired(session)) {
          reason = `Belfry session for ${session.domain} expired at ${session.expiresAt}.`;
        } else {
          reason = `Belfry session for ${session.domain} has no usable credentials.`;
        }
        return ok(JSON.stringify(setupGuidance(domain, mode, session, reason), null, 2));
      } catch (error) {
        return fail(`connect_belfry failed: ${(error as Error).message}`);
      }
    },
  );

  server.registerTool(
    "whoami",
    {
      title: "Who am I on Belfry",
      description:
        "Authenticated Belfry member: domain, pubkey, npub, auth mode, NIP-05/profile info, membership and active pass status. Fails closed when not signed in or expired; run `openbelfry-mcp setup` to sign in.",
      annotations: { readOnlyHint: true },
    },
    async () => {
      try {
        const session = requireSession();
        const result = await clientFromSession(session).whoami();
        return ok(JSON.stringify(result, null, 2));
      } catch (error) {
        return authErrorResult(error);
      }
    },
  );

  server.registerTool(
    "check_pass",
    {
      title: "Check Belfry pass status",
      description:
        "Check whether a pubkey holds an active Belfry pass (defaults to the authenticated user's pubkey). Queries /api/v1/me for self and /api/v1/whois (guardrail owners fallback) for other keys. Fails closed when not signed in or expired; run `openbelfry-mcp setup` to sign in.",
      inputSchema: z.object({
        pubkey: z
          .string()
          .regex(/^[0-9a-fA-F]{64}$/, "pubkey must be 64 hex characters")
          .optional()
          .describe("64-hex pubkey to check; defaults to the authenticated member."),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ pubkey }) => {
      try {
        const session = requireSession();
        const result = await clientFromSession(session).checkPass(pubkey);
        return ok(JSON.stringify(result, null, 2));
      } catch (error) {
        return authErrorResult(error);
      }
    },
  );

  server.registerTool(
    "export_data_csv",
    {
      title: "Export Belfry data as CSV",
      description:
        "Export the authenticated user's accessible Belfry data as valid RFC 4180 CSV (header row, CRLF, quoted/escaped fields). Datasets: profile, passes, sessions, summary. Fails closed when not signed in or expired; run `openbelfry-mcp setup` to sign in.",
      inputSchema: z.object({
        dataset: z
          .enum(["profile", "passes", "sessions", "summary"])
          .optional()
          .describe("Dataset to export (default: summary)."),
      }),
      annotations: { readOnlyHint: true },
    },
    async ({ dataset }) => {
      try {
        const session = requireSession();
        const client = clientFromSession(session);
        const wanted = dataset ?? "summary";
        if (wanted === "profile") {
          const me = await client.whoami();
          const headers = [
            "domain",
            "pubkey",
            "npub",
            "auth_mode",
            "nip05",
            "email",
            "member",
            "steward",
            "active_pass",
            "pass_count",
          ];
          const csv = serializeCsv(headers, [
            [
              me.domain,
              me.pubkey,
              me.npub ?? "",
              me.mode,
              me.nip05 ?? "",
              me.email ?? "",
              me.member,
              me.steward,
              me.active_pass,
              me.passes.length,
            ],
          ]);
          return ok(csv);
        }
        if (wanted === "passes") {
          const me = await client.whoami();
          const rows = me.passes.map((p) => [
            p.id,
            p.state,
            p.tier ?? "",
            p.date_start ?? "",
            p.date_end ?? "",
            p.payment ?? "",
            p.tokens,
          ]);
          return ok(serializeCsv(PASS_COLUMNS, rows));
        }
        if (wanted === "sessions") {
          const sessions = await client.listSessions();
          const rows = sessions.map((s) =>
            SESSION_COLUMNS.map((key) => (s[key] === null || s[key] === undefined ? "" : s[key])),
          );
          return ok(serializeCsv(SESSION_COLUMNS, rows));
        }
        // summary
        const me = await client.whoami();
        const sessions = await client.listSessions();
        const headers = [
          "domain",
          "pubkey",
          "npub",
          "auth_mode",
          "nip05",
          "member",
          "steward",
          "active_pass",
          "pass_count",
          "session_count",
        ];
        const csv = serializeCsv(headers, [
          [
            me.domain,
            me.pubkey,
            me.npub ?? "",
            me.mode,
            me.nip05 ?? "",
            me.member,
            me.steward,
            me.active_pass,
            me.passes.length,
            sessions.length,
          ],
        ]);
        return ok(csv);
      } catch (error) {
        return authErrorResult(error);
      }
    },
  );
}
