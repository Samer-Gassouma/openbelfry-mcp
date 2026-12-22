/**
 * HTTP client for Belfry discovery, OAuth/Connect token exchange and authenticated API calls.
 *
 * Grounded in the real repositories:
 * - Discovery: GET https://<domain>/.well-known/belfry.json (discovery.py)
 * - NIP-05: GET https://<domain>/.well-known/nostr.json?name=<name> (mail.py / Keycast)
 * - Sign in: belfry.<domain>/connect/{authorize,token,revoke,logout} (connect.py)
 *   and apps.<domain>/api/oauth/{authorize,token,revoke} + /api/nostr (appsignin.py)
 * - API: belfry.<domain>/api/v1/<name> (console.map_host rewrites to /api/<name>), NIP-98
 *   (kind 27235, Authorization: Nostr <base64>) for /api/me, /api/whois, /api/me/sessions;
 *   Bearer access token for POST /api/nostr (appsignin.py).
 */
import { AuthError, setupCommand, type AuthMode, type BelfrySession } from "./session.js";
import { hexToNpub, nip98Authorization, signNip98Event } from "../utils/nostr.js";

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export class BelfryError extends Error {
  readonly status: number | null;
  readonly code: string | null;
  readonly body: unknown;
  readonly url: string;

  constructor(message: string, opts: { status?: number | null; code?: string | null; body?: unknown; url?: string } = {}) {
    super(message);
    this.name = "BelfryError";
    this.status = opts.status ?? null;
    this.code = opts.code ?? null;
    this.body = opts.body;
    this.url = opts.url ?? "";
  }
}

export interface BelfryDiscovery {
  belfry?: string;
  code?: Record<string, string>;
  name?: string;
  domain?: string;
  site?: string;
  console?: string;
  api?: {
    base?: string;
    me?: string;
    invites?: string;
    email_code?: string;
    session?: string;
    channel_invites?: string;
    cards?: string;
    follows?: string;
    apply?: string;
    [key: string]: unknown;
  };
  relays?: { community?: string; groups?: string; signer?: string[] };
  blossom?: string;
  nostr?: { pubkey?: string; npub?: string };
  sign_in?: {
    login?: string;
    keycast?: string;
    connect?: { authorize?: string; token?: string; logout?: string };
    sessions?: {
      pubkey?: string;
      npub?: string;
      relays?: string[];
      api?: string;
      skill?: string;
    };
  };
  encrypted?: { format?: number };
  [key: string]: unknown;
}

export interface PassInfo {
  id: number | string;
  state: string;
  tier: string | null;
  date_start: string | null;
  date_end: string | null;
  payment: string | null;
  tokens: number;
}

export interface ProfileInfo {
  nip05: string | null;
  pubkey: string;
  relays: string[];
}

export interface WhoamiResult {
  domain: string;
  pubkey: string;
  npub: string | null;
  mode: AuthMode;
  nip05: string | null;
  email: string | null;
  member: boolean;
  steward: boolean;
  active_pass: boolean;
  passes: PassInfo[];
  role: string | null;
  profile: ProfileInfo | null;
  belfry: {
    name: string | null;
    encrypted_format: number | null;
    session_api: string | null;
  } | null;
}

export interface CheckPassResult {
  domain: string;
  pubkey: string;
  active: boolean;
  kind: "member" | "agent" | "guest" | null;
  role: string | null;
  source: string;
  passes?: PassInfo[];
  note?: string;
}

export interface SessionRecord {
  application_name?: string;
  redirect_origin?: string;
  bunker_pubkey?: string;
  client_pubkey?: string;
  created_at?: string | number | null;
  last_activity?: string | number | null;
  activity_count?: number | null;
  [key: string]: unknown;
}

export interface BelfryClientOptions {
  fetchImpl?: FetchLike;
  now?: () => number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function normalizePasses(raw: unknown): PassInfo[] {
  if (!Array.isArray(raw)) return [];
  const out: PassInfo[] = [];
  for (const item of raw) {
    if (!isRecord(item)) continue;
    out.push({
      id: typeof item.id === "number" || typeof item.id === "string" ? item.id : "",
      state: typeof item.state === "string" ? item.state : "unknown",
      tier: typeof item.tier === "string" ? item.tier : null,
      date_start: typeof item.date_start === "string" ? item.date_start : null,
      date_end: typeof item.date_end === "string" ? item.date_end : null,
      payment: typeof item.payment === "string" ? item.payment : null,
      tokens: typeof item.tokens === "number" ? item.tokens : 0,
    });
  }
  return out;
}

interface RequestOptions {
  body?: unknown;
  rawBody?: string;
  auth?: boolean;
  headers?: Record<string, string>;
  bearerOverride?: string;
}

export class BelfryClient {
  readonly session: BelfrySession;
  private readonly fetchImpl: FetchLike;
  private readonly now: () => number;
  private discoveryCache: BelfryDiscovery | null = null;

  constructor(session: BelfrySession, options: BelfryClientOptions = {}) {
    this.session = session;
    this.fetchImpl = options.fetchImpl ?? ((url, init) => fetch(url, init));
    this.now = options.now ?? (() => Date.now());
  }

  get origin(): string {
    return (this.session.belfryOrigin || `https://${this.session.domain}`).replace(/\/+$/, "");
  }

  get apiBase(): string {
    return (this.session.apiBaseUrl || `https://belfry.${this.session.domain}/api/v1`).replace(
      /\/+$/,
      "",
    );
  }

  /** Resolve an API-relative path ("/me") or absolute URL to a full URL. */
  resolveUrl(pathOrUrl: string): string {
    if (/^https?:\/\//i.test(pathOrUrl)) return pathOrUrl;
    const path = pathOrUrl.startsWith("/") ? pathOrUrl : `/${pathOrUrl}`;
    return `${this.apiBase}${path}`;
  }

  private async fetchJson(
    url: string,
    init: RequestInit,
    meta: { allowEmpty?: boolean } = {},
  ): Promise<unknown> {
    let res: Response;
    try {
      res = await this.fetchImpl(url, init);
    } catch (error) {
      throw new BelfryError(`Belfry request failed (${url}): ${(error as Error).message}`, {
        url,
        code: "network",
      });
    }
    const text = await res.text();
    let parsed: unknown = null;
    if (text.trim().length > 0) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (!res.ok) {
      let message = `${res.status} ${res.statusText || "request failed"}`;
      let code: string | null = null;
      if (isRecord(parsed)) {
        const detail =
          (typeof parsed.message === "string" && parsed.message) ||
          (typeof parsed.error_description === "string" && parsed.error_description) ||
          (typeof parsed.error === "string" && parsed.error) ||
          "";
        if (detail) message = `${res.status}: ${detail}`;
        if (typeof parsed.error === "string") code = parsed.error;
        else if (typeof parsed.message === "string" && parsed.message) code = parsed.message;
      } else if (typeof parsed === "string" && parsed.trim()) {
        message = `${res.status}: ${parsed.trim().slice(0, 200)}`;
      }
      throw new BelfryError(message, { status: res.status, code, body: parsed, url });
    }
    if (parsed === null && !meta.allowEmpty) {
      throw new BelfryError(`Belfry returned an empty body from ${url}`, {
        status: res.status,
        url,
        code: "empty_response",
      });
    }
    return parsed;
  }

  /** Public: GET /.well-known/belfry.json (cached). */
  async discover(): Promise<BelfryDiscovery> {
    if (this.discoveryCache) return this.discoveryCache;
    const url = `${this.origin}/.well-known/belfry.json`;
    const data = await this.fetchJson(url, { headers: { Accept: "application/json" } });
    if (!isRecord(data)) {
      throw new BelfryError(`Discovery document at ${url} is not a JSON object`, {
        url,
        code: "invalid_discovery",
      });
    }
    this.discoveryCache = data as BelfryDiscovery;
    return this.discoveryCache;
  }

  async discoverOptional(): Promise<BelfryDiscovery | null> {
    try {
      return await this.discover();
    } catch {
      return null;
    }
  }

  /** Public NIP-05 lookup: /.well-known/nostr.json?name=<local>. */
  async lookupNip05(
    nameOrAddress: string,
  ): Promise<{ name: string; nip05: string; pubkey: string | null; relays: string[] }> {
    const raw = nameOrAddress.trim().toLowerCase();
    let local = raw;
    let domain = this.session.domain;
    if (raw.includes("@")) {
      const [l, d] = raw.split("@", 2);
      local = l ?? "";
      domain = d || this.session.domain;
    }
    if (!local) throw new Error("NIP-05 name is empty");
    const origin =
      domain === this.session.domain ? this.origin : `https://${domain}`.replace(/\/+$/, "");
    const url = `${origin}/.well-known/nostr.json?name=${encodeURIComponent(local)}`;
    const data = await this.fetchJson(url, { headers: { Accept: "application/json" } }, { allowEmpty: true });
    const names = isRecord(data) && isRecord(data.names) ? data.names : {};
    const pubkeyRaw = names[local];
    const pubkey = typeof pubkeyRaw === "string" ? pubkeyRaw.toLowerCase() : null;
    let relays: string[] = [];
    if (pubkey && isRecord(data) && isRecord(data.relays)) {
      const list = data.relays[pubkey];
      if (Array.isArray(list)) relays = list.filter((r): r is string => typeof r === "string");
    }
    return { name: local, nip05: `${local}@${domain}`, pubkey, relays };
  }

  /** Build the Authorization header for a signed/authenticated Belfry API request. */
  private buildAuthHeader(
    method: string,
    url: string,
    bodyText: string | undefined,
    bearerOverride?: string,
  ): string {
    if (bearerOverride) return `Bearer ${bearerOverride}`;
    const key = this.session.nip98SecretKey?.trim();
    if (key && /^[0-9a-fA-F]{64}$/.test(key)) {
      const event = signNip98Event({
        secretKeyHex: key,
        method,
        url,
        body: bodyText === undefined ? undefined : new TextEncoder().encode(bodyText),
        createdAt: Math.floor(this.now() / 1000),
      });
      return nip98Authorization(event);
    }
    if (this.session.accessToken) return `Bearer ${this.session.accessToken}`;
    throw new AuthError(
      `Belfry session for ${this.session.domain} has no Bearer token or NIP-98 signing key. ` +
        `Run: ${setupCommand(this.session.domain)}`,
      "unauthenticated",
    );
  }

  /** Authenticated HTTP request against the Belfry API. */
  async request<T = unknown>(method: string, pathOrUrl: string, options: RequestOptions = {}): Promise<T> {
    const url = this.resolveUrl(pathOrUrl);
    const upper = method.toUpperCase();
    const bodyText = options.rawBody ?? (options.body === undefined ? undefined : JSON.stringify(options.body));
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...(options.headers ?? {}),
    };
    if (bodyText !== undefined) headers["Content-Type"] = "application/json";
    if (options.auth !== false) {
      headers.Authorization = this.buildAuthHeader(upper, url, bodyText, options.bearerOverride);
    }
    const data = await this.fetchJson(url, {
      method: upper,
      headers,
      body: bodyText,
    });
    return data as T;
  }

  /** POST /api/nostr {method, params} -> {result} with the OAuth Bearer access token. */
  async rpc<R = unknown>(method: string, params: unknown[]): Promise<R> {
    if (!this.session.accessToken) {
      throw new AuthError(
        `This session has no OAuth access token for /api/nostr. Run: ${setupCommand(this.session.domain)}`,
        "unauthenticated",
      );
    }
    const url = this.resolveUrl("/nostr");
    const bodyText = JSON.stringify({ method, params });
    const data = await this.fetchJson(url, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.session.accessToken}`,
      },
      body: bodyText,
    });
    if (!isRecord(data) || !("result" in data)) {
      throw new BelfryError(`Unexpected /api/nostr response from ${url}`, {
        url,
        code: "invalid_rpc_response",
        body: data,
      });
    }
    return data.result as R;
  }

  private async resolvePubkey(): Promise<string> {
    if (this.session.pubkey) return this.session.pubkey;
    if (this.session.accessToken) {
      const result = await this.rpc<unknown>("get_public_key", []);
      if (typeof result === "string" && /^[0-9a-f]{64}$/i.test(result)) {
        return result.toLowerCase();
      }
      throw new BelfryError("get_public_key did not return a 64-hex pubkey", {
        code: "invalid_pubkey",
      });
    }
    throw new AuthError(
      `Session for ${this.session.domain} has no pubkey. Run: ${setupCommand(this.session.domain)}`,
      "unauthenticated",
    );
  }

  /**
   * Who the authenticated member is: profile, NIP-05, membership and active passes.
   * Primary endpoint: GET /api/v1/me (discovery.py: member, steward, nip05, email, passes).
   * Fallback for older/custom endpoints: POST /api/v1/whois + /.well-known/nostr.json.
   */
  async whoami(): Promise<WhoamiResult> {
    const pubkey = await this.resolvePubkey();
    let member = false;
    let steward = false;
    let nip05: string | null = this.session.nip05 ?? null;
    let email: string | null = null;
    let passes: PassInfo[] = [];
    let role: string | null = null;
    let activePass = false;

    let meData: Record<string, unknown> | null = null;
    try {
      const raw = await this.request<unknown>("GET", "/me");
      if (isRecord(raw) && (raw.pubkey || raw.passes || raw.member !== undefined)) {
        meData = raw;
      }
    } catch (error) {
      if (error instanceof AuthError) throw error;
      if (error instanceof BelfryError) {
        if (error.status === 401 || error.status === 403) throw error;
        if (error.status !== 404 && error.status !== 405 && error.status !== 501) throw error;
      } else {
        throw error;
      }
    }

    if (meData) {
      if (typeof meData.pubkey === "string") meData.pubkey = meData.pubkey.toLowerCase();
      member = meData.member === true;
      steward = meData.steward === true;
      if (typeof meData.nip05 === "string" && meData.nip05) nip05 = meData.nip05;
      if (typeof meData.email === "string" && meData.email) email = meData.email;
      passes = normalizePasses(meData.passes);
      activePass = member || passes.some((p) => p.state === "active");
      if (typeof meData.role === "string" && meData.role) role = meData.role;
    } else {
      try {
        const raw = await this.request<unknown>("POST", "/whois", { body: { pubkeys: [pubkey] } });
        if (isRecord(raw)) {
          const people = isRecord(raw.people) ? raw.people : {};
          const kind = people[pubkey];
          if (typeof kind === "string") {
            member = kind === "member";
            activePass = kind === "member" || kind === "agent" || kind === "guest";
          }
          const roles = isRecord(raw.roles) ? raw.roles : {};
          if (typeof roles[pubkey] === "string") role = roles[pubkey] as string;
        }
      } catch (error) {
        if (error instanceof AuthError) throw error;
        if (error instanceof BelfryError && (error.status === 401 || error.status === 403)) {
          throw error;
        }
        // Keep the public profile answer below; membership cannot be confirmed.
      }
    }

    // NIP-05 / profile info from the public well-known endpoint (no auth needed).
    let profile: ProfileInfo | null = null;
    if (nip05) {
      try {
        const found = await this.lookupNip05(nip05);
        profile = { nip05: found.nip05, pubkey: found.pubkey ?? pubkey, relays: found.relays };
        if (!nip05) nip05 = found.nip05;
      } catch {
        profile = { nip05, pubkey, relays: [] };
      }
    }

    const discovery = await this.discoverOptional();
    const belfry = discovery
      ? {
          name: typeof discovery.name === "string" ? discovery.name : null,
          encrypted_format:
            isRecord(discovery.encrypted) && typeof discovery.encrypted.format === "number"
              ? discovery.encrypted.format
              : null,
          session_api:
            isRecord(discovery.sign_in) &&
            isRecord(discovery.sign_in.sessions) &&
            typeof discovery.sign_in.sessions.api === "string"
              ? discovery.sign_in.sessions.api
              : null,
        }
      : null;

    return {
      domain: this.session.domain,
      pubkey,
      npub: hexToNpub(pubkey) ?? this.session.npub ?? null,
      mode: this.session.mode,
      nip05,
      email,
      member,
      steward,
      active_pass: activePass,
      passes,
      role,
      profile,
      belfry,
    };
  }

  /**
   * Check whether a key holds an active pass.
   * Self: GET /api/v1/me (member + passes[]).
   * Other keys: POST /api/v1/whois (people map), falling back to
   * GET /api/v1/guardrail/owners/{pubkey} when configured with a service token.
   */
  async checkPass(pubkey?: string): Promise<CheckPassResult> {
    const target = (pubkey?.trim().toLowerCase() || (await this.resolvePubkey())).toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(target)) {
      throw new Error("pubkey must be 64 lowercase hex characters");
    }
    const isSelf = !pubkey || target === this.session.pubkey;
    if (isSelf) {
      const me = await this.whoami();
      const active = me.active_pass;
      return {
        domain: this.session.domain,
        pubkey: me.pubkey,
        active,
        kind: active ? (me.member ? "member" : null) : null,
        role: me.role,
        source: "/api/v1/me",
        passes: me.passes,
      };
    }

    try {
      const raw = await this.request<unknown>("POST", "/whois", {
        body: { pubkeys: [target] },
      });
      if (isRecord(raw)) {
        const people = isRecord(raw.people) ? raw.people : {};
        const kindRaw = people[target];
        const kind =
          kindRaw === "member" || kindRaw === "agent" || kindRaw === "guest" ? kindRaw : null;
        const roles = isRecord(raw.roles) ? raw.roles : {};
        const role = typeof roles[target] === "string" ? (roles[target] as string) : null;
        return {
          domain: this.session.domain,
          pubkey: target,
          active: kind !== null,
          kind,
          role,
          source: "/api/v1/whois",
        };
      }
    } catch (error) {
      if (error instanceof AuthError) throw error;
      if (error instanceof BelfryError) {
        if (error.status === 401) throw error;
        if (error.status !== 404 && error.status !== 405 && error.status !== 501 && error.status !== 403) {
          throw error;
        }
      } else {
        throw error;
      }
    }

    // Guardrail owner check: real endpoint GET /api/v1/guardrail/owners/{pubkey}.
    // It requires a service Bearer token (GUARDRAIL_OWNER_CHECK_TOKEN) and answers 503 when off.
    const bearer = this.session.guardrailToken || this.session.accessToken;
    if (!bearer) {
      throw new AuthError(
        "No service token configured for the guardrail owner check. " +
          "Sign in again or pass a session with guardrailToken/accessToken.",
        "unauthenticated",
      );
    }
    const raw = await this.request<unknown>("GET", `/guardrail/owners/${target}`, {
      bearerOverride: bearer,
    });
    if (!isRecord(raw)) {
      throw new BelfryError("Unexpected guardrail owners response", { code: "invalid_response" });
    }
    return {
      domain: this.session.domain,
      pubkey: target,
      active: raw.active === true,
      kind: null,
      role: null,
      source: `/api/v1/guardrail/owners/${target}`,
      note: "Owner check reports active membership only (no tier/role).",
    };
  }

  /** The member's signer sessions: GET /api/v1/me/sessions (discovery.py, NIP-98). */
  async listSessions(): Promise<SessionRecord[]> {
    const raw = await this.request<unknown>("GET", "/me/sessions");
    if (isRecord(raw) && Array.isArray(raw.sessions)) {
      return raw.sessions.filter(isRecord) as SessionRecord[];
    }
    if (Array.isArray(raw)) return raw.filter(isRecord) as SessionRecord[];
    return [];
  }

  /** Exchange an authorization code at the session's configured token endpoint. */
  async exchangeToken(body: Record<string, string>): Promise<Record<string, unknown>> {
    if (!this.session.tokenUrl) {
      throw new Error("Session has no tokenUrl configured; run login to start a fresh sign-in.");
    }
    const data = await this.fetchJson(this.session.tokenUrl, {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });
    if (!isRecord(data)) {
      throw new BelfryError("Token endpoint did not return a JSON object", {
        url: this.session.tokenUrl,
        code: "invalid_token_response",
      });
    }
    return data;
  }

  /** Revoke a token at the session's configured revoke endpoint (best effort caller-side). */
  async revokeToken(token: string): Promise<void> {
    if (!this.session.revokeUrl) return;
    await this.fetchJson(
      this.session.revokeUrl,
      {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ token }),
      },
      { allowEmpty: true },
    );
  }
}
