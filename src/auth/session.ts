/**
 * Local Belfry session storage and PKCE helpers.
 *
 * Session file: ~/.config/openbelfry-mcp/session.json (override with OPENBELFRY_SESSION_PATH),
 * mode 0600. Tokens, bunker URLs and optional signing keys live only in that file.
 * Everything in the authenticated tool path is fail-closed: a missing, malformed or expired
 * session throws an AuthError with the setup command instead of making an unauthenticated call.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { homedir } from "node:os";
import { hexToNpub } from "../utils/nostr.js";

export type AuthMode = "connect" | "oauth" | "headless";

export interface BelfrySession {
  version: 1;
  /** Belfry apex domain, e.g. "belfry.example" (without scheme). */
  domain: string;
  /** Apex origin used for discovery, e.g. "https://belfry.example". Override for local/mock tests. */
  belfryOrigin: string;
  /** Belfry API base, e.g. "https://belfry.<domain>/api/v1". Override for local/mock tests. */
  apiBaseUrl: string;
  mode: AuthMode;
  pubkey?: string;
  npub?: string;
  nip05?: string;
  bunkerUrl?: string;
  accessToken?: string;
  refreshToken?: string;
  tokenType?: string;
  scope?: string;
  /** ISO timestamp when the access token/session expires. Absent means no known expiry. */
  expiresAt?: string;
  refreshExpiresAt?: string;
  clientId?: string;
  authorizeUrl?: string;
  tokenUrl?: string;
  revokeUrl?: string;
  logoutUrl?: string;
  /** Optional guardrail service token for /api/v1/guardrail/owners/{pubkey}. */
  guardrailToken?: string;
  /** Optional local NIP-98 signing key (32-byte hex) for headless API calls. Never printed. */
  nip98SecretKey?: string;
  createdAt: string;
}

export class AuthError extends Error {
  readonly code: "not_authenticated" | "expired" | "invalid_session" | "unauthenticated";

  constructor(
    message: string,
    code: AuthError["code"] = "not_authenticated",
  ) {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }
}

export const DEFAULT_BELFRY_DOMAIN = "valleyofthecommons.com";

/**
 * Resolve the Belfry domain used by setup/login/guidance:
 * --belfry when given, else OPENBELFRY_DOMAIN, else valleyofthecommons.com.
 */
export function resolveBelfryDomain(belfryArg?: string | null): string {
  const fromFlag = belfryArg?.trim();
  if (fromFlag) return fromFlag;
  const fromEnv = process.env.OPENBELFRY_DOMAIN?.trim();
  if (fromEnv) return fromEnv;
  return DEFAULT_BELFRY_DOMAIN;
}

/**
 * Suggested setup command. The default Belfry needs no flags; --belfry is only an optional
 * override for self-hosted or local belfries.
 */
export function setupCommand(domain?: string): string {
  const raw = domain?.trim();
  if (!raw) return "openbelfry-mcp setup";
  let normalized = raw;
  try {
    normalized = normalizeBelfryInput(raw).domain;
  } catch {
    // keep raw
  }
  if (normalized === DEFAULT_BELFRY_DOMAIN) return "openbelfry-mcp setup";
  return `openbelfry-mcp setup --belfry ${raw}`;
}

/** Backwards-compatible alias: setup and login share the same browser auth flow. */
export function loginCommand(domain?: string): string {
  return setupCommand(domain);
}

/** Resolve the session file path, respecting OPENBELFRY_SESSION_PATH. */
export function sessionPath(): string {
  const override = process.env.OPENBELFRY_SESSION_PATH?.trim();
  if (override) return override;
  const home = process.env.HOME?.trim() || homedir();
  return join(home, ".config", "openbelfry-mcp", "session.json");
}

/**
 * Strip a known service-label prefix (belfry., apps., pass., …) only when the hostname has
 * 3+ labels. A 2-label domain such as "belfry.sh" is the apex itself and must stay intact.
 */
function stripServiceLabel(host: string): string {
  const labels = host.split(".").filter(Boolean);
  if (labels.length < 3) return host;
  return host.replace(/^(belfry|apps|chat|pass|login|preview)\./, "") || host;
}

/** Normalize a `--belfry` argument (bare domain or full URL) into origin + domain. */
export function normalizeBelfryInput(input: string): { domain: string; origin: string } {
  const raw = input.trim();
  if (!raw) throw new Error("A belfry domain is required (--belfry <domain>).");
  if (/^https?:\/\//i.test(raw)) {
    const url = new URL(raw);
    const host = url.hostname.toLowerCase().replace(/^\*\./, "");
    const domain = stripServiceLabel(host);
    return { domain, origin: url.origin.replace(/\/+$/, "") };
  }
  const host = raw
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "");
  const domain = stripServiceLabel(host);
  if (!/^[a-z0-9.-]+$/.test(domain) || !domain.includes(".")) {
    // Allow localhost/IP style mock domains if they look like host:port.
    if (!/^[a-z0-9.:-]+$/i.test(domain)) {
      throw new Error(`Invalid belfry domain: ${input}`);
    }
  }
  return { domain, origin: `https://${domain}` };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Validate and normalize a parsed session object. Throws AuthError on malformed data. */
export function parseSession(raw: unknown): BelfrySession {
  if (!isRecord(raw)) throw new AuthError("Session file is not a JSON object.", "invalid_session");
  const domain = typeof raw.domain === "string" ? raw.domain.trim().toLowerCase() : "";
  if (!domain) throw new AuthError("Session file has no domain.", "invalid_session");
  const modeRaw = raw.mode;
  const mode: AuthMode =
    modeRaw === "oauth" || modeRaw === "connect" || modeRaw === "headless" ? modeRaw : "headless";
  const belfryOrigin =
    typeof raw.belfryOrigin === "string" && raw.belfryOrigin.trim()
      ? raw.belfryOrigin.trim().replace(/\/+$/, "")
      : `https://${domain}`;
  const apiBaseUrl =
    typeof raw.apiBaseUrl === "string" && raw.apiBaseUrl.trim()
      ? raw.apiBaseUrl.trim().replace(/\/+$/, "")
      : `https://belfry.${domain}/api/v1`;
  const str = (key: string): string | undefined => {
    const v = raw[key];
    return typeof v === "string" && v.length > 0 ? v : undefined;
  };
  const pubkey = str("pubkey")?.toLowerCase();
  const session: BelfrySession = {
    version: 1,
    domain,
    belfryOrigin,
    apiBaseUrl,
    mode,
    createdAt: typeof raw.createdAt === "string" ? raw.createdAt : new Date().toISOString(),
  };
  const optionalKeys = [
    "nip05",
    "bunkerUrl",
    "accessToken",
    "refreshToken",
    "tokenType",
    "scope",
    "expiresAt",
    "refreshExpiresAt",
    "clientId",
    "authorizeUrl",
    "tokenUrl",
    "revokeUrl",
    "logoutUrl",
    "guardrailToken",
    "nip98SecretKey",
  ] as const;
  for (const key of optionalKeys) {
    const value = str(key);
    if (value !== undefined) session[key] = value;
  }
  if (pubkey) {
    session.pubkey = pubkey;
    session.npub = str("npub") ?? hexToNpub(pubkey) ?? undefined;
  } else if (str("npub")) {
    session.npub = str("npub");
  }
  return session;
}

/** Load the session file. Returns null only when the file does not exist. */
export function loadSession(): BelfrySession | null {
  const file = sessionPath();
  if (!existsSync(file)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(file, "utf8"));
  } catch (error) {
    throw new AuthError(
      `Session file ${file} is not valid JSON (${(error as Error).message}). ` +
        `Run: ${setupCommand()}`,
      "invalid_session",
    );
  }
  try {
    return parseSession(parsed);
  } catch (error) {
    if (error instanceof AuthError) {
      throw new AuthError(
        `${error.message} Run: ${setupCommand()}`,
        "invalid_session",
      );
    }
    throw error;
  }
}

/** Save a session atomically with 0600 permissions (directory 0700). */
export function saveSession(session: BelfrySession): string {
  const normalized = parseSession(session);
  const file = sessionPath();
  const dir = dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    // best effort; some filesystems do not support chmod
  }
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(normalized, null, 2) + "\n", { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, file);
  chmodSync(file, 0o600);
  return file;
}

/** Remove the local session file (no-op if absent). */
export function clearSession(): void {
  const file = sessionPath();
  try {
    unlinkSync(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

/** True when the session has an expiry timestamp that is in the past (or unparseable). */
export function isExpired(session: BelfrySession, nowMs: number = Date.now()): boolean {
  if (!session.expiresAt) return false;
  const expires = Date.parse(session.expiresAt);
  if (Number.isNaN(expires)) return true;
  return expires <= nowMs;
}

/** True when the session carries usable authentication material. */
export function hasCredentials(session: BelfrySession): boolean {
  return Boolean(
    session.accessToken || session.nip98SecretKey || session.bunkerUrl || session.pubkey,
  );
}

/**
 * Fail-closed session gate. Throws AuthError when there is no session file, no credentials,
 * or the session is expired.
 */
export function requireSession(nowMs: number = Date.now()): BelfrySession {
  const session = loadSession();
  if (!session) {
    throw new AuthError(
      `Not signed in to Belfry. Run: ${setupCommand()} ` +
        `(use --belfry <domain> only for self-hosted/local belfries)`,
      "not_authenticated",
    );
  }
  if (isExpired(session, nowMs)) {
    throw new AuthError(
      `Belfry session for ${session.domain} expired at ${session.expiresAt}. ` +
        `Run: ${setupCommand(session.domain)}`,
      "expired",
    );
  }
  if (!hasCredentials(session)) {
    throw new AuthError(
      `Belfry session for ${session.domain} has no usable credentials. ` +
        `Run: ${setupCommand(session.domain)}`,
      "unauthenticated",
    );
  }
  return session;
}

// ── PKCE (RFC 7636) ───────────────────────────────────────────────────────────────────────
export function base64UrlEncode(input: Buffer | Uint8Array): string {
  return Buffer.from(input).toString("base64url");
}

/** Generate a PKCE code_verifier: 64 base64url chars from 48 random bytes. */
export function generateCodeVerifier(): string {
  return base64UrlEncode(randomBytes(48));
}

/** S256 code_challenge for a verifier: BASE64URL(SHA256(ASCII(verifier))). */
export function generateCodeChallenge(verifier: string): string {
  return createHash("sha256").update(verifier, "ascii").digest("base64url");
}

/** Random OAuth state value. */
export function generateState(): string {
  return base64UrlEncode(randomBytes(24));
}
