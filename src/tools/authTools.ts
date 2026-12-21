/** Three authenticated Belfry tools. Strictly fail-closed without a valid session. */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { AuthError, loginCommand, requireSession, type BelfrySession } from "../auth/session.js";
import { BelfryClient, BelfryError } from "../auth/belfryClient.js";
import { serializeCsv } from "../utils/csv.js";
import { fail, ok, type TextToolResult } from "./contextTools.js";

function authErrorResult(error: unknown): TextToolResult {
  if (error instanceof AuthError) {
    const hint = error.message.includes("openbelfry-mcp login")
      ? error.message
      : `${error.message} Run: ${loginCommand()}`;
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
    "whoami",
    {
      title: "Who am I on Belfry",
      description:
        "Authenticated Belfry member: domain, pubkey, npub, auth mode, NIP-05/profile info, membership and active pass status. Fails closed when not signed in or expired.",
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
        "Check whether a pubkey holds an active Belfry pass (defaults to the authenticated user's pubkey). Queries /api/v1/me for self and /api/v1/whois (guardrail owners fallback) for other keys. Fails closed when not signed in or expired.",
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
        "Export the authenticated user's accessible Belfry data as valid RFC 4180 CSV (header row, CRLF, quoted/escaped fields). Datasets: profile, passes, sessions, summary. Fails closed when not signed in or expired.",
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
