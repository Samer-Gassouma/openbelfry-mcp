/**
 * Builds data/index.json from the real OpenBelfry repositories.
 * Deterministic (sorted paths, no timestamps, no secrets, no personal data) and bounded in size.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  ArchitectureComponent,
  ArchitectureInfo,
  DocChunk,
  EndpointInfo,
  IndexData,
  Recipe,
  RepoMap,
  RepoMapEntry,
  SubdomainInfo,
} from "./schema.js";

export const DEFAULT_REPOS_DIR = "/home/ivan/openbelfry";
export const DEFAULT_OUT_PATH = fileURLToPath(new URL("../../data/index.json", import.meta.url));

const MAX_CHUNK_CHARS = 240;
const MAX_CHUNKS_PER_FILE = 6;
const MAX_CHUNKS_IMPORTANT = 14;
const MAX_PARTS_PER_HEADING = 2;

const IMPORTANT_DOC_RE =
  /(server\/(CLAUDE|README)\.md|server\/docs\/(encrypted|own-signer|register|whois|actions|guests|mail|events|sessions|requirements\/server|GUARDRAIL_DEVELOPMENT)\.md|server\/skills\/belfry-app\/SKILL\.md|services\/onboarding\/README\.md|services\/signer\/README\.md|chat\/(BELFRY-API|README)\.md|infra\/README\.md)$/;

function maxChunksFor(relPath: string): number {
  return IMPORTANT_DOC_RE.test(relPath) ? MAX_CHUNKS_IMPORTANT : MAX_CHUNKS_PER_FILE;
}

// ── curated architecture (from server/CLAUDE.md, README.md, Caddyfile, docs) ────────────────
const COMPONENTS: ArchitectureComponent[] = [
  {
    name: "Onboarding service",
    service: "onboarding",
    host: "belfry.<domain> (API /api/v1, console), <domain>, pass.<domain>, apps.<domain>/api/oauth/*, dropbox.<domain>, *.preview.<domain>",
    port: "8100 (internal)",
    description:
      "FastAPI (Python >=3.12) service in server/services/onboarding/belfry_onboarding: the belfry's API (belfry.<domain>/api/v1, mapped to /api/<name> by console.map_host), sign-in (connect.py, passlogin.py, passkeys.py), OAuth for apps (appsignin.py), discovery (discovery.py), whois, sessions, register, console pages, mail handling, events, website publishing and the guardrail bridge (guardrails.py).",
    source: "server/services/onboarding/belfry_onboarding/app.py",
  },
  {
    name: "Signer (belfry-signer)",
    service: "signer",
    host: "internal only; answers NIP-46 on wss://bunker.<domain>",
    port: "8200 on signer-api network (internal)",
    description:
      "Rust service in server/services/signer (default SIGNER=belfry since 2026-11-23): holds members' identity keys derived from the custody seed (HKDF-SHA256 salt belfry/custody/v1), seals keys at rest with the master key (AES-256-GCM), signs for onboarding over an internal bearer-token API, and answers NIP-46 (kind 24133) as a bunker relay client for app connections. Keys never leave the signer (PRIV-30).",
    source: "server/services/signer/README.md",
  },
  {
    name: "Community relay",
    service: "relay (rnostr)",
    host: "wss://relay.<domain>, wss://relay.members.<domain>",
    port: "8080 (internal)",
    description:
      "Members-only Nostr relay (rnostr): profiles, calendar, proposals, DM gift wraps, device lists (8570), conversation keys (8571), framed messages (8572), NIP-42 AUTH.",
    source: "server/infra/relay/README.md",
  },
  {
    name: "Groups relay",
    service: "groups-relay (zooid, NIP-29)",
    host: "wss://groups-relay.<domain>",
    port: "3334 (internal)",
    description:
      "NIP-29 groups relay with Belfry patches: channels, groups, event chats; members only after NIP-42 AUTH; its member API answers only the internal host name groups-relay:3334.",
    source: "server/infra/groups-relay/README.md",
  },
  {
    name: "Bunker relay",
    service: "keycast-relay",
    host: "wss://bunker.<domain>",
    port: "8080 (internal)",
    description:
      "Nostr relay carrying NIP-46 signer requests/responses between the signer and apps; open to any key, announced in belfry.json sign_in.sessions.relays.",
    source: "server/infra/proxy/Caddyfile",
  },
  {
    name: "Blossom",
    service: "blossom-gate -> blossom",
    host: "https://blossom.<domain>",
    port: "80 (gate) -> Blossom (internal)",
    description:
      "File server behind a gate: uploads need an active pass (BUD-02, kind 24242 auth), reads are public, request body capped at 25MB.",
    source: "server/infra/proxy/Caddyfile",
  },
  {
    name: "Web chat",
    service: "chat (static build)",
    host: "https://chat.<domain>",
    port: "80 (static)",
    description:
      "The belfry's shipped chat (source: /home/ivan/openbelfry/chat): React/Vite offline-first web app talking directly to relays, bunker, blossom and belfry.<domain>/api/v1.",
    source: "chat/README.md",
  },
  {
    name: "Proxy",
    service: "proxy (Caddy)",
    host: "one hostname per service under <domain>",
    port: "80/443 (or 8080/8443 behind nginx)",
    description:
      "Caddy reverse proxy: automatic TLS, per-IP rate limits, CSP per browser app, admin_only by ADMIN_NETS, branded error pages. File: server/infra/proxy/Caddyfile.",
    source: "server/infra/proxy/Caddyfile",
  },
  {
    name: "Register",
    service: "onboarding (SQLite) / optional Odoo",
    host: "belfry.<domain>/api/v1",
    port: "n/a",
    description:
      "The belfry's own register (REGISTER=belfry, register.py, SQLite in register-data volume): people, passes, invites, applications, e-mail codes, reports, feedback, followers. Odoo (--odoo, shop.<domain>, port 8069) is an optional add-on for invoicing and the older register mode.",
    source: "server/docs/register.md",
  },
  {
    name: "Optional OSV apps & wallet services",
    service: "calendar, vote, village, groups, git, wallet, mint, issuer, verifier, push-gateway",
    host: "calendar./vote./people./market./photos./programme./groups./git./wallet./mint./issuer./verifier./push.<domain>",
    port: "calendar 80, vote 8080, village 8080-8083, groups 80, git 7334, wallet 80, mint 8085, issuer 7005, verifier 7004, push-gateway 8200 (internal)",
    description:
      "The Open Source Village app suite and wallet services are optional (OSV_APPS / EXTRA_APPS / profiles); a default install serves the shipped chat, relays, blossom, mail and onboarding.",
    source: "server/infra/README.md",
  },
  {
    name: "Postgres & Redis",
    service: "postgres, redis",
    host: "internal",
    port: "5432 / 6379 (internal)",
    description:
      "Databases for Odoo, Authentik, Keycast and the groups relay; Redis is Keycast's cache. A belfry on SIGNER=belfry and REGISTER=belfry needs neither Odoo, Authentik, Keycast nor Redis.",
    source: "server/infra/README.md",
  },
];

const SUBDOMAIN_PURPOSE: Record<string, string> = {
  "<domain>": "Community website (nsite) on the apex; start page, events, /skills, /docs; proxies to onboarding:8100",
  "www.<domain>": "Redirects permanently to https://<domain>",
  "belfry.<domain>": "The belfry console and API: /api/v1/* (mapped to /api/*), /connect/*, /me/login, /apps, /members, /skills, static app routes; proxies to onboarding:8100",
  "apps.<domain>": "Apps home + sign-in: on SIGNER=belfry, /api/oauth/*, /api/auth/oidc/logout and /api/nostr go to onboarding:8100 (appsignin.py); otherwise Keycast (keycast:3000). Old app paths redirect to <domain>",
  "login.<domain>": "Authentik login (legacy) or redirect to https://chat.<domain>/ when SIGNER=belfry; reverse_proxy authentik-server:9000",
  "pass.<domain>": "Participant pages: claim, /me (pass on phone), /check, /door, /tokens, status; onboarding:8100",
  "chat.<domain>": "Web chat static build (root /srv/apps/chat); proxies to chat:80; /theme/* -> onboarding:8100",
  "relay.<domain>": "Community relay (rnostr) WebSocket; relay:8080",
  "relay.members.<domain>": "New name for the members-only community relay; relay:8080",
  "groups-relay.<domain>": "NIP-29 groups relay (zooid); groups-relay:3334",
  "blossom.<domain>": "Blossom file server via blossom-gate:80 (25MB body cap, CSP sandbox)",
  "bunker.<domain>": "NIP-46 bunker relay WebSocket; keycast-relay:8080",
  "preview.<domain>": "Older website preview links; onboarding:8100",
  "*.preview.<domain>": "Per-version website preview host (<code>.preview.<domain>); on-demand TLS; onboarding:8100",
  "dropbox.<domain>": "Drop box pages and their own sign-in (/me/login); onboarding:8100",
  "shop.<domain>": "Odoo registry/billing and invite pages (optional add-on); odoo:8069",
  "mint.<domain>": "Cashu community token mint (optional wallet services); mint:8085",
  "wallet.<domain>": "Village token wallet (optional); wallet:80",
  "issuer.<domain>": "OpenID4VCI credential issuer (optional); issuer:7005",
  "verifier.<domain>": "OpenID4VP verifier (optional); verifier:7004",
  "calendar.<domain>": "OSV calendar static app (optional); calendar:80",
  "vote.<domain>": "Anonymous polls app (optional); vote:8080",
  "people.<domain>": "Village directory app (optional); village:8080",
  "market.<domain>": "Village marketplace app (optional); village:8081",
  "photos.<domain>": "Village photos app (optional); village:8082",
  "programme.<domain>": "Village programme app (optional); village:8083",
  "groups.<domain>": "Flotilla groups app (optional); groups:80",
  "git.<domain>": "ngit-grasp git server: relay + Git Smart HTTP, private (NIP-42/NIP-98); git:7334",
  "push.<domain>": "Push gateway (only on the publisher's belfry, PUSH_GATEWAY=1); push-gateway:8200",
};

function parseCaddySubdomains(reposDir: string): SubdomainInfo[] {
  const file = join(reposDir, "server", "infra", "proxy", "Caddyfile");
  if (!existsSync(file)) return [];
  const lines = readFileSync(file, "utf8").split(/\r?\n/);
  const found = new Map<string, { targets: Set<string>; redirect?: string }>();
  let current: string[] | null = null;
  const normalizeHost = (raw: string): string => {
    let h = raw.trim();
    h = h.replace(/\{\$ODOO_HOST_PREFIX:shop\}\./g, "shop.");
    h = h.replace(/\{\$BELFRY_DOMAIN\}/g, "<domain>");
    h = h.replace(/\.<domain>\./g, ".<domain>");
    return h;
  };
  for (const line of lines) {
    if (current === null) {
      if (/^\s/.test(line) || !line.trim().endsWith("{")) continue;
      const header = line.trim().replace(/\s*\{\s*$/, "");
      if (!header || header.startsWith("(") || header.startsWith("#")) continue;
      if (header.startsWith("{")) continue;
      const hosts = header
        .split(",")
        .map(normalizeHost)
        .filter((h) => h.includes("<domain>"));
      if (hosts.length === 0) continue;
      current = hosts;
      for (const h of hosts) {
        if (!found.has(h)) found.set(h, { targets: new Set() });
      }
      continue;
    }
    if (line === "}") {
      current = null;
      continue;
    }
    const proxy = /^\s*reverse_proxy\s+([^\s{]+)/.exec(line);
    if (proxy?.[1]) {
      for (const h of current) found.get(h)?.targets.add(proxy[1]);
    }
    const redir = /^\s*redir\s+(\S+)\s+permanent/.exec(line);
    if (redir?.[1]) {
      for (const h of current) {
        const rec = found.get(h);
        if (rec) rec.redirect = redir[1];
      }
    }
    const respond = /^\s*respond\s+/.exec(line);
    if (respond && current.includes("push.<domain>")) {
      for (const h of current) found.get(h)?.targets.add("push-gateway:8200");
    }
  }
  const out: SubdomainInfo[] = [];
  for (const host of [...found.keys()].sort()) {
    const rec = found.get(host)!;
    const targets = [...rec.targets].sort();
    if (rec.redirect) targets.push(`redirect -> ${rec.redirect}`);
    out.push({
      host,
      targets,
      purpose: SUBDOMAIN_PURPOSE[host] ?? "See server/infra/proxy/Caddyfile",
      source: "server/infra/proxy/Caddyfile",
    });
  }
  return out;
}

const AUTH_SPEC = {
  sign_in: {
    protocol: "OAuth 2.0 authorization code + PKCE S256 (required; code_challenge length >= 43)",
    endpoints_connect:
      "belfry.<domain>/connect/{authorize,token,revoke,logout} (connect.py; Caddy/console.map_host serves /console/connect/*)",
    endpoints_oauth_legacy_shape:
      "apps.<domain>/api/oauth/{authorize,token,revoke}, /api/auth/oidc/logout, POST /api/nostr (appsignin.py on SIGNER=belfry)",
    authorize_query:
      "client_id, redirect_uri (exact; origin = app address, no query/fragment), state, code_challenge, code_challenge_method=S256[, prompt=none]",
    token_request:
      "POST JSON {grant_type:'authorization_code', code, client_id, redirect_uri, code_verifier}",
    token_response_connect:
      "{bunker_url:'bunker://...', token_type:'bunker', pubkey, npub}",
    token_response_oauth:
      "{access_token, refresh_token, token_type:'Bearer', expires_in:3600, pubkey, scope:'policy:belfry-event', bunker_url}",
    token_lifetimes:
      "authorization code: once within 300s (connect.py CODE_SECONDS); access token 3600s; refresh token 30 days, single use and rotated; one sign-in keeps at most 50 grants",
    approval:
      "Only apps approved by a belfry admin get a session. Apps are known by their address (redirect_uri origin / app address). Requests/approvals/withdrawals are Nostr events kinds 8550/8551/8552 with tags r (app address), client (name), p (belfry key); admins approve at belfry.<domain>/apps. An unapproved app is shown a 403 page and never redirected to (no error redirect either).",
    sign_in_page:
      "Email address + 6-digit mailed code (10 minutes, five tries), passkey, or one tap when the browser is already signed in to belfry.<domain>. prompt=none returns error=login_required when not signed in and the app is approved; without approval the flow never redirects back.",
    logout: "GET belfry.<domain>/connect/logout?return_to=<app address>; POST /api/oauth/revoke {token}",
    sources: [
      "server/skills/belfry-app/SKILL.md",
      "server/services/onboarding/belfry_onboarding/connect.py",
      "server/services/onboarding/belfry_onboarding/appsignin.py",
      "server/services/onboarding/belfry_onboarding/discovery.py",
    ],
  },
  sessions: {
    purpose: "Sign in as name@domain from apps that cannot redirect (bots, agents, native apps).",
    discovery:
      "GET https://<domain>/.well-known/belfry.json -> sign_in.sessions {pubkey, npub, relays, api: https://belfry.<domain>/api/v1/session, skill}",
    dm_flow:
      "Fresh session key per sign-in; NIP-17 gift-wrapped kind 14 DM on sign_in.sessions.relays wss://bunker.<domain> with {nip05, app}; belfry replies ['belfry','code_sent'] then ['belfry','open'], ['nip05',...], ['bunker','bunker://...']",
    http_flow:
      "NIP-98 signed with the session key: POST /api/v1/session {nip05, app, client?} -> {state:'code_sent', to, nip05}; POST /api/v1/session/verify {code} -> {state:'open', bunker_url, pubkey, npub, nip05}",
    error_codes:
      "404 unknown, 403 app_not_approved, 409 no_email/own_key/mismatch/key_taken, 410 expired, 422 invalid/wrong_code, 429 too_many, 503 signer",
    source: "server/services/onboarding/belfry_onboarding/sessions.py",
  },
  nip46: {
    relay: "wss://bunker.<domain>",
    url: "bunker://<connection pubkey>?relay=wss://bunker.<domain>&secret=...",
    client: "nostr-tools BunkerSigner.fromBunker(sessionSecret, parseBunkerInput(url)) then connect()",
    methods:
      "connect, get_public_key, sign_event, nip44_encrypt, nip44_decrypt, nip04_encrypt, nip04_decrypt, ping, get_relays, switch_relays (null), Belfry derive_secret (own apps/wallet only)",
    binding:
      "A connection is bound to one client key: either made for client_pubkey at token exchange or bound by the URL secret on first connect (unclaimed connections expire after SIGNER_UNCLAIMED_SECONDS=600).",
    source: "server/services/signer/README.md",
  },
  nip98: {
    kind: 27235,
    header: "Authorization: Nostr <base64(JSON event)>",
    tags: "['u', <full request URL>], ['method', 'GET'|'POST'|...] and for a body ['payload', sha256_hex(body)]",
    rules:
      "created_at within 60s; event id and Schnorr signature verified; u must name one of the belfry's public URLs for that endpoint (pass.<domain>/api/<name>, <domain>/api/<name>, or belfry.<domain>/api/v1/<name>); method matches; event id accepted once (replay refused)",
    used_by:
      "GET /api/v1/me, POST /api/v1/whois, /api/v1/me/sessions, /api/v1/invites, /api/v1/session, /api/email-code, /api/v1/guardrail/* (or console session), /wallet/pass-tokens, git and Blossom",
    sources: [
      "server/services/onboarding/belfry_onboarding/wallet_tokens.py",
      "server/services/onboarding/belfry_onboarding/holder_invites.py",
    ],
  },
  identity: {
    model:
      "Identity and membership are separate: a person's Nostr key is their identity; role and passes are the belfry's register record. Ending a membership never touches the key.",
    keys:
      "A private key never leaves the machine that made it (PRIV-30). The signer holds member identity keys; each device makes its own device/session key at sign-in; no key export/import/move to own key.",
    address: "NIP-05 name <username>@<domain>; /.well-known/nostr.json?name=<username> -> {names:{name:pubkey}}",
    account_key:
      "Account key derived HKDF-SHA256(salt 'belfry/custody/v1', IKM custody seed, info 'belfry/nostr/v1/<vine_id>/<version>')",
    source: "server/CLAUDE.md, server/services/signer/README.md",
  },
};

const ENCRYPTION = {
  format: 3,
  status:
    "Format 3 is built and used on every belfry since 2026-12-01; belfry.json advertises encrypted.format = 3. Format 1 (docs/sealed.md) remains readable; sealed-v2 was never built.",
  model:
    "One conversation key pair per conversation. Every device makes its own key at sign-in (the session's client key). A sending device creates a conversation key pair, encrypts the secret once for every device of every member, stores it at the belfry, and encrypts every message for the conversation key's public half; each message names the key it used.",
  kinds:
    "8570 device lists (pubkey = belfry), 8571 conversation keys, 8572 framed messages (seal kind 13 signed by sending device; rumor kinds 14/15/7/5/1301; private group /h tag), 28572 typing, 8573 key packs, 8574 ask, 8575 answer",
  rotation:
    "Next sender makes a new key when any device list changed or the key is 30 days old; concurrent keys are fine (each message names its key).",
  scope:
    "Protects message content from the belfry/admins/disk readers. Does not hide metadata (who writes to whom, when, how much); a dishonest belfry or mailbox takeover can add a device and read new messages, never earlier ones; device lists show additions with Remove.",
  source: "server/docs/encrypted.md",
};

const KEY_RULES = [
  "Identity and membership stay separate: Nostr key is identity, role/passes are the belfry's register record.",
  "A private key never leaves the machine that made it (PRIV-30); the signer holds identity keys, devices make their own key at sign-in, no export/import.",
  "The register is the belfry's own SQLite (REGISTER=belfry, register.py); Odoo is an optional add-on (--odoo, shop.<domain>).",
  "Local and offline first: apps keep events on device, record actions in an IndexedDB outbox, serve answers immediately and do work behind the answer (SRV-67).",
  "Wire formats are never invented by one platform (N-0): a new kind/tag/endpoint gets a contract and shared vectors first; prefer an existing NIP (N-00).",
  "API rules (SRV-40..42): fixed JSON error codes, CORS also on errors, 503 relay instead of empty 200, NIP-98 on every signed call, idempotent creates.",
  "Privacy: never render text from the URL; never print secrets or full e-mail addresses; no personal member data in code, tests, logs or pages.",
  "Names, not ids (UI-30..35): never show npub/key/id as text.",
  "No community's look in the code (SRV-3): one base theme; looks are theme folders.",
  "Encrypted conversations use format 3 (docs/encrypted.md): one key per conversation, advertised in belfry.json.",
  "A belfry on SIGNER=belfry needs neither Keycast nor Authentik nor Redis; identity keys live in services/signer.",
  "Public docs live at https://openbelfry.org/docs; code is the last word when a contract disagrees.",
];

// ── curated endpoint catalog (all verified against the repositories) ─────────────────────────
const ENDPOINTS: EndpointInfo[] = [
  // Discovery / public
  { method: "GET", path: "/.well-known/belfry.json", host: "<domain>, pass.<domain>, belfry.<domain>", service: "onboarding", auth: "none (CORS any origin)", purpose: "Discovery: name, domain, relays, blossom, api.base, console, sign_in.connect/sessions, encrypted.format=3, skills, agents_join", source: "server/services/onboarding/belfry_onboarding/discovery.py" },
  { method: "GET", path: "/.well-known/nostr.json?name=<name>", host: "<domain>, belfry.<domain>", service: "onboarding (SIGNER=belfry) / Keycast", auth: "none", purpose: "NIP-05 lookup: names map (username -> pubkey), relays for outside messaging; own signer answered by mail.py", source: "server/services/onboarding/belfry_onboarding/mail.py" },
  { method: "GET", path: "/health", host: "pass.<domain>, belfry.<domain>", service: "onboarding", auth: "none", purpose: "Health check: {\"status\":\"ok\"}", source: "server/services/onboarding/belfry_onboarding/app.py" },
  { method: "GET", path: "/api/me", host: "belfry.<domain>/api/v1/me, pass.<domain>/api/me", service: "onboarding", auth: "NIP-98", purpose: "Key status: pubkey, npub, member, steward, nip05, email, passes[] (id,state,tier,date_start,date_end,payment,tokens)", source: "server/services/onboarding/belfry_onboarding/discovery.py" },
  { method: "GET", path: "/api/me/sessions", host: "belfry.<domain>/api/v1/me/sessions", service: "onboarding", auth: "NIP-98 (member with signer key)", purpose: "List the member's signer sessions/connections (application_name, redirect_origin, bunker_pubkey, client_pubkey, created_at, last_activity, activity_count)", source: "server/services/onboarding/belfry_onboarding/discovery.py" },
  { method: "POST", path: "/api/me/sessions/revoke", host: "belfry.<domain>/api/v1/me/sessions/revoke", service: "onboarding", auth: "NIP-98", purpose: "Revoke a session by bunker_pubkey (optional by=client key); ends the app grant and signer connection", source: "server/services/onboarding/belfry_onboarding/discovery.py" },
  { method: "POST", path: "/api/whois", host: "belfry.<domain>/api/v1/whois", service: "onboarding", auth: "NIP-98, caller holds an active pass", purpose: "Classify up to 500 pubkeys: people map member|agent|guest (absent = no active pass), roles, testers, agent_names, agents_run, tags; {directory:true} returns members directory", source: "server/services/onboarding/belfry_onboarding/whois.py" },
  { method: "POST", path: "/api/session", host: "belfry.<domain>/api/v1/session", service: "onboarding", auth: "NIP-98 (fresh session key)", purpose: "name@domain sign-in step 1: {nip05, app, client?} mails a 6-digit code; returns {state:'code_sent', to, nip05}", source: "server/services/onboarding/belfry_onboarding/sessions.py" },
  { method: "POST", path: "/api/session/verify", host: "belfry.<domain>/api/v1/session/verify", service: "onboarding", auth: "NIP-98 (same session key)", purpose: "name@domain sign-in step 2: {code} -> {state:'open', bunker_url, pubkey, npub, nip05}; errors 403 app_not_approved etc.", source: "server/services/onboarding/belfry_onboarding/sessions.py" },
  { method: "POST", path: "/api/email-code", host: "belfry.<domain>/api/v1/email-code", service: "onboarding", auth: "NIP-98 (any key)", purpose: "Mail a 6-digit code to prove an e-mail address for a key (10 min, five tries, rate limited); /api/email-code/verify checks it", source: "server/services/onboarding/belfry_onboarding/email_code.py" },
  { method: "GET", path: "/api/invites", host: "belfry.<domain>/api/v1/invites", service: "onboarding", auth: "NIP-98, active pass (holder or agent)", purpose: "List the holder's invites; POST /api/invites {email?, name?, note?} creates one; GET /api/invites/<id>; POST /api/invites/<id>/revoke", source: "server/services/onboarding/belfry_onboarding/holder_invites.py" },
  { method: "GET", path: "/api/channel-invites/<token>", host: "belfry.<domain>/api/v1/channel-invites/<token>", service: "onboarding", auth: "none (public invite info)", purpose: "Guest link info; POST .../join joins with a device key; POST /api/v1/channel-invites creates (NIP-98)", source: "server/services/onboarding/belfry_onboarding/guests.py" },
  { method: "POST", path: "/api/guest/save", host: "belfry.<domain>/api/v1/guest/save", service: "onboarding", auth: "NIP-98 (guest key)", purpose: "A guest adds name/e-mail; POST /api/v1/guest/save/verify verifies the mailed code", source: "server/services/onboarding/belfry_onboarding/guests.py" },
  { method: "GET", path: "/api/me/follows", host: "belfry.<domain>/api/v1/me/follows", service: "onboarding", auth: "NIP-98", purpose: "Announcements by e-mail subscriptions: GET reads, POST writes", source: "server/services/onboarding/belfry_onboarding/followers.py" },
  { method: "POST", path: "/api/username", host: "belfry.<domain>/api/v1/username", service: "onboarding", auth: "NIP-98 (member)", purpose: "A member changes their NIP-05 username/address", source: "server/services/onboarding/belfry_onboarding/usernames.py" },
  { method: "POST", path: "/api/admins", host: "belfry.<domain>/api/v1/admins", service: "onboarding", auth: "NIP-98 (admin)", purpose: "Admins give/remove the admin role from the chat", source: "server/services/onboarding/belfry_onboarding/admins.py" },
  { method: "GET", path: "/api/places", host: "belfry.<domain>/api/v1/places", service: "onboarding", auth: "none for GET ?q=, NIP-98 for POST", purpose: "City lookup for profiles; members add places", source: "server/services/onboarding/belfry_onboarding/places.py" },
  { method: "POST", path: "/api/website/publish", host: "belfry.<domain>/api/v1/website/publish", service: "onboarding", auth: "NIP-98 (belfry admins)", purpose: "Publish a shared preview as the community website (nsite)", source: "server/services/onboarding/belfry_onboarding/website.py" },
  { method: "POST", path: "/api/agent-requests", host: "belfry.<domain>/api/v1/agent-requests", service: "onboarding", auth: "NIP-98 (agent key)", purpose: "An agent asks to join; instructions at belfry.<domain>/agents.md; /api/v1/agent-requests/me checks its own state", source: "server/services/onboarding/belfry_onboarding/agentrequests.py" },
  { method: "POST", path: "/api/events/<link>/chat", host: "belfry.<domain>/api/v1/events/<link>/chat", service: "onboarding", auth: "NIP-98", purpose: "Event chat/participants/photos/links endpoints (/api/events in eventchat.py); events API under /api/events", source: "server/services/onboarding/belfry_onboarding/eventchat.py" },

  // Guardrail bridge
  { method: "GET", path: "/api/v1/guardrail/status", host: "belfry.<domain>", service: "onboarding", auth: "human session: console cookie, NIP-98 or dev header", purpose: "Guardrail status: counts of agents, pending JIT, handoffs, audit allows/denies", source: "server/services/onboarding/belfry_onboarding/guardrails.py" },
  { method: "GET", path: "/api/v1/guardrail/me", host: "belfry.<domain>", service: "onboarding", auth: "session/NIP-98", purpose: "Caller identity and guardrail role for the agent guardrail bridge", source: "server/services/onboarding/belfry_onboarding/guardrails.py" },
  { method: "GET", path: "/api/v1/guardrail/agents", host: "belfry.<domain>", service: "onboarding", auth: "session/NIP-98; PUT/DELETE admin", purpose: "List agent role bindings; PUT /agents/{pubkey}/role sets role; DELETE /agents/{pubkey} removes", source: "server/services/onboarding/belfry_onboarding/guardrails.py" },
  { method: "POST", path: "/api/v1/guardrail/check", host: "belfry.<domain>", service: "onboarding", auth: "session/NIP-98", purpose: "Evaluate an agent action (file_read, file_write, shell_exec, git_commit, git_push, secret_access) against policy; appends audit", source: "server/services/onboarding/belfry_onboarding/guardrails.py" },
  { method: "GET", path: "/api/v1/guardrail/jit", host: "belfry.<domain>", service: "onboarding", auth: "session/NIP-98", purpose: "Just-in-time elevation requests: GET/POST /jit, POST /jit/{id}/decide; also GET/POST /handoffs, GET /audit, POST /sandbox-data, GET /sandbox-data/{dataset}", source: "server/services/onboarding/belfry_onboarding/guardrails.py" },
  { method: "GET", path: "/api/v1/guardrail/owners/{pubkey}", host: "belfry.<domain>", service: "onboarding", auth: "Bearer GUARDRAIL_OWNER_CHECK_TOKEN (service); 503 unless configured", purpose: "Whether an agent's owning key still holds an active member pass (not guest/agent): {pubkey, active}", source: "server/services/onboarding/belfry_onboarding/guardrails.py" },

  // Sign-in on belfry.<domain>
  { method: "GET", path: "/connect/authorize", host: "belfry.<domain>", service: "onboarding (connect.py, served as /console/connect/authorize)", auth: "browser; requires PKCE S256 code_challenge (>=43 chars)", purpose: "Sign in with <domain> page: OAuth 2.0 authorize; shows app by address/name, sign-in with e-mail+code, passkey or known browser, admin approval offer", source: "server/services/onboarding/belfry_onboarding/connect.py" },
  { method: "POST", path: "/connect/token", host: "belfry.<domain>", service: "onboarding (connect.py)", auth: "client_id + redirect_uri + code_verifier (PKCE); code single-use 300s", purpose: "Exchange authorization code -> {bunker_url, token_type:'bunker', pubkey, npub}; errors invalid_grant, app_not_approved, own_key, key_taken", source: "server/services/onboarding/belfry_onboarding/connect.py" },
  { method: "POST", path: "/connect/revoke", host: "belfry.<domain>", service: "onboarding (connect.py)", auth: "none", purpose: "App forgets its bunker URL; answers {state:'ok'} (the connection is removed on the account page)", source: "server/services/onboarding/belfry_onboarding/connect.py" },
  { method: "GET", path: "/connect/logout", host: "belfry.<domain>", service: "onboarding (connect.py)", auth: "browser session cookie", purpose: "End the belfry browser session and signer session, redirect to return_to only when that app is approved", source: "server/services/onboarding/belfry_onboarding/connect.py" },
  { method: "POST", path: "/connect/send, /connect/verify, /connect/continue, /connect/approve", host: "belfry.<domain>", service: "onboarding (connect.py, under /console/connect/*)", auth: "same-origin page flow (flow id + csrf + cookie)", purpose: "Sign-in wizard steps: send code to email, verify 6-digit code, continue as known browser, approve app request; passkey options/verify under /connect/passkey/*", source: "server/services/onboarding/belfry_onboarding/connect.py" },

  // apps.<domain> compatibility (SIGNER=belfry)
  { method: "GET", path: "/api/oauth/authorize", host: "apps.<domain>", service: "onboarding (appsignin.py)", auth: "browser; redirects 302 to belfry.<domain>/connect/authorize with query intact", purpose: "Keycast-shaped OAuth authorize entry point; disabled unless SIGNER=belfry and session secret set", source: "server/services/onboarding/belfry_onboarding/appsignin.py" },
  { method: "POST", path: "/api/oauth/token", host: "apps.<domain>", service: "onboarding (appsignin.py)", auth: "client_id + redirect_uri + code_verifier; refresh_token single-use", purpose: "grant_type authorization_code|refresh_token -> {access_token, refresh_token, token_type:'Bearer', expires_in:3600, pubkey, scope:'policy:belfry-event', bunker_url}; errors access_denied(self_custody|app_not_approved), invalid_grant, invalid_request", source: "server/services/onboarding/belfry_onboarding/appsignin.py" },
  { method: "POST", path: "/api/oauth/revoke", host: "apps.<domain>", service: "onboarding (appsignin.py)", auth: "{token} (access or refresh), CORS", purpose: "Revoke the grant and end its signer connection; answers {}", source: "server/services/onboarding/belfry_onboarding/appsignin.py" },
  { method: "GET", path: "/api/auth/oidc/logout", host: "apps.<domain>", service: "onboarding (appsignin.py)", auth: "none", purpose: "Redirect 303 to belfry.<domain>/connect/logout?return_to=...", source: "server/services/onboarding/belfry_onboarding/appsignin.py" },
  { method: "POST", path: "/api/nostr", host: "apps.<domain> (also belfry.<domain>/api/v1/nostr)", service: "onboarding (appsignin.py)", auth: "Bearer access token", purpose: "Remote signing RPC {method, params} -> {result}; methods get_public_key, sign_event, nip44_encrypt/decrypt, nip04_encrypt/decrypt, derive_secret (wallet only); outside apps limited by remoteapps.allowed", source: "server/services/onboarding/belfry_onboarding/appsignin.py" },

  // Pages
  { method: "GET", path: "/me", host: "pass.<domain>", service: "onboarding (mypass.py)", auth: "/me session cookie (PASS_PAGE_SECRET)", purpose: "Pass on the phone: tier, dates, QR renewed every 30s; /me/qr, /me/login, /me/callback, POST /me/logout, POST /me/invites", source: "server/services/onboarding/belfry_onboarding/mypass.py" },
  { method: "GET", path: "/check/<token>", host: "pass.<domain>", service: "onboarding (mypass.py)", auth: "none", purpose: "Door check page for a QR token (pass id.expiry.HMAC, TTL 90s); shows tier/validity, never a name", source: "server/services/onboarding/belfry_onboarding/mypass.py" },
  { method: "GET", path: "/events/<link>", host: "<domain>", service: "onboarding (events.py)", auth: "none", purpose: "Public event page, .ics, cover; GET /events", source: "server/services/onboarding/belfry_onboarding/events.py" },
  { method: "GET", path: "/apply", host: "<domain>", service: "onboarding (apply.py, applyverified.py)", auth: "none for page; /api/apply/* NIP-98", purpose: "Apply to join; /api/apply/start, /api/apply/verify, /api/apply/status, /api/login/start, /api/login/verify", source: "server/services/onboarding/belfry_onboarding/apply.py" },
  { method: "GET", path: "/invite/<token>", host: "belfry.<domain>", service: "onboarding (invite.py)", auth: "none", purpose: "Membership invite link: name + e-mail, confirmation by mail, then opens membership", source: "server/services/onboarding/belfry_onboarding/invite.py" },

  // Signer internal (not public)
  { method: "PUT", path: "/accounts/{vine_id}", host: "signer internal (signer-api:8200)", service: "signer", auth: "Bearer signer_token (onboarding only)", purpose: "Create/ensure account with derived key; GET /accounts/{vine_id}; PUT .../username; GET /names/{username}; POST .../status", source: "server/services/signer/src/api.rs" },
  { method: "POST", path: "/accounts/{vine_id}/connections", host: "signer internal", service: "signer", auth: "Bearer signer_token", purpose: "Create/list/revoke bunker connections (NIP-46); POST /accounts/{vine_id}/sign|encrypt|decrypt|derive; GET /health", source: "server/services/signer/src/api.rs" },

  // Relays / Blossom
  { method: "WS", path: "/ (Nostr relay, NIP-42 AUTH)", host: "wss://relay.<domain>, wss://relay.members.<domain>", service: "relay (rnostr)", auth: "members only, NIP-42 AUTH signed by member key (or session)", purpose: "Community event relay: profiles, calendar, proposals, gift wraps (kind 1059), device lists (8570), conversation keys (8571), framed messages (8572)", source: "server/infra/proxy/Caddyfile" },
  { method: "WS", path: "/ (NIP-29 groups relay)", host: "wss://groups-relay.<domain>", service: "groups-relay (zooid)", auth: "NIP-42 AUTH; member/guest subscription checked by groups relay", purpose: "Channels, groups, event chats; kind 9 etc.; member API only on internal host groups-relay:3334", source: "server/infra/proxy/Caddyfile" },
  { method: "WS", path: "/ (NIP-46 bunker relay)", host: "wss://bunker.<domain>", service: "keycast-relay", auth: "open to any key; requests are kind 24133 p-tagged to a connection key, NIP-44/NIP-04 encrypted", purpose: "Carries NIP-46 requests/responses between apps and the signer", source: "server/infra/proxy/Caddyfile" },
  { method: "PUT", path: "/upload", host: "https://blossom.<domain>", service: "blossom-gate -> blossom", auth: "BUD-02 kind 24242 authorization signed by member key; active pass required to write", purpose: "Upload files (max 25MB body); reads are public; gateway forwards to blossom", source: "server/infra/proxy/Caddyfile" },

  // Chat client endpoints (from chat/BELFRY-API.md)
  { method: "GET", path: "/api/channel-invites/<token>", host: "belfry.<domain>/api/v1", service: "onboarding (guests.py)", auth: "public (GET); join/invite creation NIP-98 as chat's session", purpose: "Chat guest links: info, join, create; also /api/guest/save(/verify), /api/me/sessions(/revoke), /api/me/follows, /api/username, /api/admins, /api/places, /api/website/publish", source: "chat/BELFRY-API.md" },
];

// ── repo maps ────────────────────────────────────────────────────────────────
function repoMaps(reposDir: string): Record<string, RepoMap> {
  const has = (repo: string, rel: string) => existsSync(join(reposDir, repo, rel));
  const entry = (repo: string, path: string, kind: RepoMapEntry["kind"], purpose: string): RepoMapEntry | null =>
    has(repo, path) ? { path, kind, purpose } : null;
  const build = (repo: string, root: string, description: string, entries: Array<RepoMapEntry | null>): RepoMap => ({
    root,
    description,
    entries: entries.filter((e): e is RepoMapEntry => e !== null),
  });
  const serverRoot = join(reposDir, "server");
  const onboardingDir = "services/onboarding";
  const signerDir = "services/signer";
  return {
    server: build("server", serverRoot, "Main Belfry server repo: docs, skills, onboarding FastAPI service, Rust signer, infra/config and installer.", [
      entry("server", "CLAUDE.md", "doc", "Rules, current status, where to look first; requirements docs/*.md outrank contracts, code is last word"),
      entry("server", "README.md", "doc", "What runs: onboarding, signer, relays, blossom, mail, chat, proxy, register, optional apps"),
      entry("server", "CONTRIBUTING.md", "doc", "Repo layout, local setup, test/CLI commands, security invariants, deploy checklist"),
      entry("server", "docs/", "dir", "Contracts per feature (encrypted.md format 3, own-signer.md, register.md, whois, mail, events, guardrails…) + docs/requirements/*.md rules"),
      entry("server", "skills/", "dir", "Agent skills served at belfry.<domain>/skills/<name>.md (belfry-app, belfry-install, belfry-steward, belfry-theme…)"),
      entry("server", onboardingDir, "service", "Onboarding service (FastAPI, Python >=3.12, port 8100): API, sign-in, discovery, register, mail, console, guardrails"),
      entry("server", signerDir, "service", "Rust signer (belfry-signer): holds identity keys, internal API on signer-api:8200, NIP-46 bunker on wss://bunker.<domain>"),
      entry("server", "services/village", "service", "Village apps process: directory, market, photos, programme (ports 8080-8083)"),
      entry("server", "services/vote", "service", "Anonymous polls app + API (port 8080)"),
      entry("server", "services/push-gateway", "service", "Push gateway for phone apps (port 8200, push.<domain>)"),
      entry("server", "infra/proxy/Caddyfile", "config", "Reverse proxy: all subdomains, targets, rate limits, CSP, admin_only nets"),
      entry("server", "infra/docker-compose.yml", "config", "Base stack: services and local ports; overlays for prod, signer, noodoo, nowallet, nginx"),
      entry("server", "infra/README.md", "doc", "Compose stack: services table, ports, secrets, bootstrap, helper scripts"),
      entry("server", "infra/DEPLOY.md", "doc", "Running a belfry on a server: hostnames, proxy, admin network, custody seed, backups"),
      entry("server", "infra/scripts/belfry", "file", "The installed server's belfry command (apply, config, compose, logs…)"),
      entry("server", "install.sh", "file", "Fresh-server installer (Docker, firewall, proxy, default SIGNER=belfry, REGISTER=belfry; --odoo optional)"),
      entry("server", "odoo/", "dir", "Optional Odoo add-on (belfry_pass module): invoicing/older register"),
    ]),
    signer: build("signer", join(serverRoot, signerDir), "Belfry's own Rust signer (RustCrypto + rust-nostr): custody keys, sealing, internal API, NIP-46 bunker.", [
      entry("server", `${signerDir}/README.md`, "doc", "Reference: keys derivation, sealing, usernames, bunker connections, internal API, migration"),
      entry("server", `${signerDir}/src/api.rs`, "file", "HTTP API: /accounts/{vine_id}, /names/{username}, connections, sign/encrypt/decrypt/derive, health"),
      entry("server", `${signerDir}/src/signer.rs`, "file", "Account/key operations, import, connections, derive, export/migration"),
      entry("server", `${signerDir}/src/bunker.rs`, "file", "NIP-46 bunker loop over the bunker relay (kind 24133 requests, NIP-44/NIP-04)"),
      entry("server", `${signerDir}/src/keys.rs`, "file", "HKDF key derivation from custody seed, test vectors"),
      entry("server", `${signerDir}/src/store.rs`, "file", "SQLite storage for accounts, sealed keys, connections, settings"),
      entry("server", `${signerDir}/src/vault.rs`, "file", "AES-256-GCM sealing with master key"),
      entry("server", `${signerDir}/src/limits.rs`, "file", "Signing limits for outside apps; shared vectors in vectors/limits.json"),
      entry("server", `${signerDir}/src/main.rs`, "file", "Process wiring, networks, settings"),
      entry("server", `${signerDir}/vectors/limits.json`, "file", "Shared test vectors for outside-app signing limits (signer + onboarding remoteapps.py)"),
    ]),
    onboarding: build("onboarding", join(serverRoot, onboardingDir), "Onboarding FastAPI service — the belfry's API and pages (belfry_onboarding/).", [
      entry("server", `${onboardingDir}/README.md`, "doc", "Layout, run, CLI commands, configuration env vars, endpoint table"),
      entry("server", `${onboardingDir}/belfry_onboarding/app.py`, "file", "create_app: middleware (console_host, dropbox_host, preview_host), registers all route modules"),
      entry("server", `${onboardingDir}/belfry_onboarding/connect.py`, "file", "Sign in with <domain>: OAuth 2.0 code + PKCE authorize/token/revoke/logout, sign-in wizard, approved apps"),
      entry("server", `${onboardingDir}/belfry_onboarding/appsignin.py`, "file", "Keycast-shaped /api/oauth/* and /api/nostr RPC; Bearer token grants (access 1h, refresh 30d)"),
      entry("server", `${onboardingDir}/belfry_onboarding/discovery.py`, "file", "/.well-known/belfry.json document, /api/me, /api/me/sessions(/revoke), API CORS"),
      entry("server", `${onboardingDir}/belfry_onboarding/sessions.py`, "file", "name@domain sign-in by NIP-17 DM or NIP-98 HTTPS /api/session(/verify); opens bunker"),
      entry("server", `${onboardingDir}/belfry_onboarding/whois.py`, "file", "POST /api/whois: member/agent/guest per key, roles, testers, tags, directory"),
      entry("server", `${onboardingDir}/belfry_onboarding/guardrails.py`, "file", "AgentGuard bridge: /api/v1/guardrail/* (status, me, agents, check, jit, handoffs, audit, sandbox, owners/{pubkey})"),
      entry("server", `${onboardingDir}/belfry_onboarding/remoteapps.py`, "file", "Remote Nostr apps (nostrconnect://) + allowed() signing rules shared with signer limits"),
      entry("server", `${onboardingDir}/belfry_onboarding/mypass.py`, "file", "Pass on the phone /me, QR tokens, door check /check/<token>"),
      entry("server", `${onboardingDir}/belfry_onboarding/register.py`, "file", "Belfry's own SQLite register (REGISTER=belfry): people, passes, invites, applications…"),
      entry("server", `${onboardingDir}/belfry_onboarding/core.py`, "file", "Activation, revocation, refunds, reconcile, expire, tokens, keys"),
      entry("server", `${onboardingDir}/belfry_onboarding/console.py`, "file", "Console on belfry.<domain>; map_host rewrites /api/v1/* -> /api/*; members, profile, status"),
      entry("server", `${onboardingDir}/belfry_onboarding/holder_invites.py`, "file", "NIP-98 authenticate() helper and /api/invites endpoints"),
      entry("server", `${onboardingDir}/belfry_onboarding/wallet_tokens.py`, "file", "check_nip98() validator (kind 27235, 60s, u/method/payload tags) and pass-tokens"),
      entry("server", `${onboardingDir}/belfry_onboarding/mail.py`, "file", "/.well-known/nostr.json answer (own signer usernames, _smtp/_groups) and mail delivery"),
      entry("server", `${onboardingDir}/belfry_onboarding/apps.py`, "file", "Approved apps registry, app_uri/origin/approval, Nostr events 8550-8552"),
      entry("server", `${onboardingDir}/belfry_onboarding/guests.py`, "file", "Guest links/channel invites/guest save"),
      entry("server", `${onboardingDir}/belfry_onboarding/events.py`, "file", "Belfry events, public /events pages, tickets/check-in support"),
      entry("server", `${onboardingDir}/belfry_onboarding/settings.py`, "file", "Pydantic settings from env/secrets files"),
      entry("server", `${onboardingDir}/belfry_onboarding/clients/`, "dir", "Clients: odoo, authentik, keycast, signer, issuer, verifier, mint"),
      entry("server", `${onboardingDir}/tests/`, "dir", "Pytest suite with in-memory fakes (test_connect.py, test_discovery.py, test_whois.py, test_guardrails.py…)"),
    ]),
    chat: build("chat", join(reposDir, "chat"), "Belfry web chat: offline-first React/Vite PWA, served at chat.<domain>.", [
      entry("chat", "README.md", "doc", "What the chat does, how it works, build commands, shipped-app note"),
      entry("chat", "BELFRY-API.md", "doc", "Every endpoint/host the chat uses: sign-in, bunker, relays, blossom, belfry.<domain>/api/v1"),
      entry("chat", "CONTRIBUTING.md", "doc", "Local setup, typecheck/build/test commands, invariants (osv ids must not change)"),
      entry("chat", "src/config.ts", "file", "All Belfry endpoints derived from the domain; SIGNIN (connect vs oauth), BELFRY hosts, discovery, domains"),
      entry("chat", "src/core/auth.ts", "file", "OAuth PKCE start/finish, session save, guest join, signer setup, revoke/logout"),
      entry("chat", "src/core/sync.ts", "file", "Store sync, IndexedDB outbox, relay publish, NIP-98 signedFetch/Blossom uploads, retries"),
      entry("chat", "src/core/model.ts", "file", "Views derived from the event log (groups, profiles, events, DMs)"),
      entry("chat", "src/core/actions.ts", "file", "User actions as Nostr events through the outbox"),
      entry("chat", "src/core/dm.ts", "file", "NIP-17 direct messages, Mail, shared inboxes"),
      entry("chat", "src/core/nip46.ts", "file", "NIP-46 signer client (BunkerSigner) and remote signer connection"),
      entry("chat", "src/core/conn.ts", "file", "Signer socket/connection manager with timeouts and retries"),
      entry("chat", "src/core/sealed.ts", "file", "Format 1 sealed/letterbox encryption (history, still readable)"),
      entry("chat", "src/core/sealedcore.ts", "file", "Crypto core for sealed conversations"),
      entry("chat", "src/core/sealedrt.ts", "file", "Runtime for encrypted conversations/devices (format 3 integration)"),
      entry("chat", "src/core/enc/", "dir", "Format 3 encryption modules (conversation keys, device lists)"),
      entry("chat", "src/core/guardrail.ts", "file", "Guardrail bridge client and docs"),
      entry("chat", "src/core/places.ts", "file", "Places / town UI data"),
      entry("chat", "src/ui/App.tsx", "file", "Top-level routing (#/<section>), lazy screens, sidebar/phone layout, Me screen, route branches (~line 470-530)"),
      entry("chat", "src/ui/Places.tsx", "file", "Town screens (Home, Calendar, Groups, Todos), SidePlaces/TabBar navigation, TodayWidgets"),
      entry("chat", "src/ui/common.tsx", "file", "Shared UI primitives: Topbar, go/back/useRoute, Btn, SwitchRow"),
      entry("chat", "src/ui/Login.tsx", "file", "Sign-in, join, welcome, membership screens"),
      entry("chat", "src/ui/Admin.tsx", "file", "Admin screens"),
      entry("chat", "src/ui/Chat.tsx", "file", "Channel list, channel view, thread view"),
      entry("chat", "src/styles.css", "file", "All styles (large; responsive, themes, wide layout)"),
      entry("chat", "tools/", "dir", "Build/test helper scripts (tools/tests/*.mjs)"),
    ]),
    infra: build("infra", join(serverRoot, "infra"), "Compose stack, reverse proxy, deployment config and scripts.", [
      entry("server", "infra/README.md", "doc", "Services table with local ports, secrets model, bootstrap, checks"),
      entry("server", "infra/DEPLOY.md", "doc", "Production deployment: hostnames, proxy, admin network, custody seed, backups, restore"),
      entry("server", "infra/proxy/Caddyfile", "config", "All public hostnames and reverse_proxy targets, TLS, rate limits, CSP, security headers, admin_only"),
      entry("server", "infra/docker-compose.yml", "config", "Base stack and published local ports (onboarding 8100, chat 3300, relay 3090, blossom-gate 3100, keycast-relay 3080, postgres, redis, optional odoo 8069, authentik 9000…)"),
      entry("server", "infra/docker-compose.prod.yml", "config", "Public overlay: proxy, restart policies, no published ports"),
      entry("server", "infra/docker-compose.signer.yml", "config", "SIGNER=belfry overlay: signer service, no Keycast/Authentik/Redis"),
      entry("server", "infra/docker-compose.signer-prod.yml", "config", "Proxy side of SIGNER=belfry (SIGNER env for Caddyfile)"),
      entry("server", "infra/docker-compose.noodoo.yml", "config", "REGISTER=belfry overlay: Odoo only with --profile odoo"),
      entry("server", "infra/docker-compose.nowallet.yml", "config", "No wallet services overlay"),
      entry("server", "infra/docker-compose.nginx.yml", "config", "nginx on 80/443 in front of Caddy (8080/8443 loopback)"),
      entry("server", "infra/scripts/", "dir", "gen-secrets.sh, bootstrap.sh, smoke.sh, custody-seed.sh, belfry command, backup.sh, checks"),
      entry("server", "infra/relay/", "config", "Community relay (rnostr) configuration"),
      entry("server", "infra/blossom/", "config", "Blossom server + gate configuration"),
      entry("server", "infra/groups-relay/", "config", "Groups relay (zooid NIP-29) build/config"),
      entry("server", "infra/git/", "config", "Git server (ngit-grasp) config"),
      entry("server", "infra/shipped-apps/chat/", "dir", "Built chat shipped with every belfry (installed into data/apps/chat)"),
      entry("server", "infra/data/", "dir", "Installed app routes/assets and per-community data (not source)"),
    ]),
  };
}

// ── recipes ──────────────────────────────────────────────────────────────────
const RECIPES: Recipe[] = [
  {
    task: "add-onboarding-endpoint",
    title: "Add an endpoint to the onboarding service",
    summary:
      "Add a FastAPI route module in belfry_onboarding/, register it in app.create_app, use the shared NIP-98 authenticate() helper, add a contract doc and pytest tests.",
    files: [
      "server/services/onboarding/belfry_onboarding/<new_module>.py",
      "server/services/onboarding/belfry_onboarding/app.py",
      "server/services/onboarding/belfry_onboarding/holder_invites.py (authenticate(), ApiError pattern)",
      "server/services/onboarding/belfry_onboarding/whois.py (compact NIP-98 JSON endpoint example)",
      "server/services/onboarding/tests/test_<feature>.py",
      "server/docs/<feature>.md (contract) and server/docs/requirements/* if a rule changes",
      "server/infra/proxy/Caddyfile (only if the route needs a different rate limit/CSP or is public on a new host)",
    ],
    steps: [
      "Read the closest existing module (holder_invites.py for auth + errors, whois.py for a read endpoint, discovery.py for public JSON) and its test.",
      "Create belfry_onboarding/<new_module>.py with PATH = '/api/<name>' and def register(app: FastAPI) -> None that adds routes via @app.post(PATH)/@app.get(PATH).",
      "For authenticated calls use pubkey = authenticate(svc, request.app.state.api_seen, request.headers.get('authorization'), request.method, request.url.path, body) from holder_invites.py; return 401 via ApiError or JSONResponse({'error','message'}).",
      "Remember map_host: belfry.<domain>/api/v1/<name> reaches the route as /api/<name>; NIP-98 u tags may name pass.<domain>/api/<name>, <domain>/api/<name> or belfry.<domain>/api/v1/<name>.",
      "Use JSONResponse with Cache-Control: no-store, fixed JSON error codes, and CORS on errors for browser-called routes (discovery.py api_cors handles /api/*).",
      "Register the module in app.py create_app (the block of *.register(app) calls around lines 365-460), right next to related modules.",
      "Add tests in services/onboarding/tests/test_<feature>.py using FastAPI TestClient and the in-memory fakes in tests/fakes.py; cover 401/403 and success shapes.",
      "Document the contract in server/docs/<feature>.md (method, path, auth, request/response, error codes) and update README endpoint table if participant-facing.",
    ],
    test_commands: [
      "cd server/services/onboarding && pytest tests/test_<feature>.py",
      "cd server/services/onboarding && pytest",
      "cd server/services/onboarding && ruff check . && ruff format --check .",
    ],
  },
  {
    task: "add-chat-tab",
    title: "Add a tab/screen to the web chat",
    summary:
      "Create a React screen in chat/src/ui, route it by hash section in App.tsx, add a nav entry (Me card or Places navigation), and keep network/state logic in src/core.",
    files: [
      "chat/src/ui/<Name>.tsx (new screen component)",
      "chat/src/ui/App.tsx (route branch around lines 470-530; lazyOf import near top; Me/nav buttons around lines 700-770)",
      "chat/src/ui/Places.tsx (SidePlaces / TabBar / placeOf for town-level tabs)",
      "chat/src/core/nav.ts (route/history helpers: replaceHash)",
      "chat/src/ui/common.tsx (Topbar, go/back/useRoute, Btn, SwitchRow)",
      "chat/src/core/<feature>.ts (state, sync, network; no UI code in src/core)",
      "chat/src/core/signedin.ts or src/core/sync.ts (assemble NIP-98 envelope / call belfryFetch)",
      "chat/src/styles.css and chat/src/ui/icons.tsx (styles/icon if needed)",
    ],
    steps: [
      "Keep all non-UI logic in chat/src/core/<feature>.ts (offline-first rules: write to the IndexedDB outbox first and show immediately).",
      "Create chat/src/ui/<Name>.tsx exporting a screen component; use Topbar/back/go from ui/common.tsx and existing card/row CSS classes.",
      "Lazy-load heavy screens at the top of App.tsx with const X = lazyOf(() => import('./<Name>'), 'X') and wrap usage in <Suspense> (already handled by App).",
      "Add a route branch in App.tsx: const [section, a, b, c, d, e] = route; then 'else if (section === \"<section>\") view = <X />' alongside the other section checks.",
      "Add a way in: a button in Me (App.tsx) using onClick={() => go('<section>')}, or a town nav entry in Places.tsx (SidePlaces/TabBar/placeOf) when it belongs to the home/places shell.",
      "For network calls use the existing signed request helpers (src/core/sync.ts signed fetch / Blossom, src/core/auth.ts session) and endpoints from src/config.ts; never hardcode hostnames.",
      "Run typecheck and build; check both themes where relevant (VITE_THEME=belfry).",
    ],
    test_commands: [
      "cd chat && npm run typecheck",
      "cd chat && npm run build",
      "cd chat && VITE_THEME=belfry npx vite build",
      "cd chat && node tools/tests/guardrail.mjs  # if guardrail code was touched",
    ],
  },
  {
    task: "integrate-belfry-signin",
    title: "Integrate Sign in with Belfry (OAuth 2.0 + PKCE S256)",
    summary:
      "Send the user to belfry.<domain>/connect/authorize (or apps.<domain>/api/oauth/authorize), exchange the code at /connect/token or /api/oauth/token, and use the returned bunker_url/NIP-46 session. Only admin-approved apps get a session.",
    files: [
      "server/skills/belfry-app/SKILL.md (canonical app integration guide)",
      "server/services/onboarding/belfry_onboarding/connect.py (authorize/token/revoke/logout, PKCE S256, app approval)",
      "server/services/onboarding/belfry_onboarding/appsignin.py (apps.<domain>/api/oauth/* + /api/nostr Bearer grant endpoints)",
      "server/services/onboarding/belfry_onboarding/discovery.py (sign_in.connect and sign_in.sessions in belfry.json)",
      "server/services/onboarding/belfry_onboarding/apps.py (approved apps by address; events 8550-8552)",
      "chat/src/config.ts (SIGNIN endpoints selection, hosts derived from domain)",
      "chat/src/core/auth.ts (reference PKCE start/finish implementation)",
      "chat/BELFRY-API.md (hosts/endpoints the chat uses)",
    ],
    steps: [
      "Discover the belfry: GET https://<domain>/.well-known/belfry.json; read sign_in.connect.{authorize,token,logout} (fallback https://belfry.<domain>/connect/...) and relays.sign. Keep the app's redirect_uri origin as its address.",
      "Get the app approved by a belfry admin: until the redirect_uri origin (app address) is approved, a member's sign-in creates an approval request instead of a session, and an unapproved address is never redirected back. Admins approve at belfry.<domain>/apps (Nostr events kinds 8550 request / 8551 approve / 8552 withdraw on the community relay).",
      "Generate PKCE: code_verifier = base64url(48 random bytes) (43-128 chars), code_challenge = base64url(SHA-256(ASCII(verifier))), state = random. Persist verifier+state (localStorage for web) before redirecting.",
      "Redirect the browser to authorize?client_id=<app>&redirect_uri=<exact page>&state=<state>&code_challenge=<challenge>&code_challenge_method=S256[&prompt=none]. PKCE S256 is mandatory (code_challenge >= 43 chars).",
      "On callback verify state, take ?code (or ?error; error=login_required on silent prompt=none when not signed in), then POST JSON {grant_type:'authorization_code', code, client_id, redirect_uri, code_verifier} to the token endpoint. Codes are single-use within 300s.",
      "Connect mode response: {bunker_url, token_type:'bunker', pubkey, npub}. OAuth mode response (apps.<domain>/api/oauth/token): {access_token, refresh_token, token_type:'Bearer', expires_in:3600, pubkey, scope, bunker_url}; refresh tokens are single-use and rotate, reuse ends the sign-in.",
      "Use the session: NIP-46 connect to bunker_url with a fresh client key (nostr-tools BunkerSigner.fromBunker) on wss://bunker.<domain>, or use the Bearer access_token with POST apps.<domain>/api/nostr {method, params} (get_public_key, sign_event, nip44/nip04 encrypt/decrypt). Store bunker_url + client secret; never handle the user's identity key.",
      "Sign out: POST revoke {token} to /connect/revoke or /api/oauth/revoke (ends grant + signer connection), forget local bunker_url/session key, and send the browser to /connect/logout?return_to=<app>. Calling /connect/token works with code_challenge_method only S256; never downgrade.",
    ],
    test_commands: [
      "cd chat && npm run typecheck",
      "cd server/services/onboarding && pytest tests/test_connect.py tests/test_discovery.py",
      "cd server/services/onboarding && pytest tests/test_appsignin.py  # if present in your checkout",
    ],
  },
  {
    task: "export-csv",
    title: "Export authenticated Belfry data as RFC 4180 CSV",
    summary:
      "Collect the caller's data from the real authenticated endpoints, map to stable columns, and serialize with strict RFC 4180 quoting (CRLF, doubled quotes, quoted commas/newlines).",
    files: [
      "openbelfry-mcp: src/utils/csv.ts (serializeCsv, recordsToCsv, escapeCsvField)",
      "openbelfry-mcp: src/tools/authTools.ts (export_data_csv tool: datasets profile|passes|sessions|summary)",
      "server/services/onboarding/belfry_onboarding/discovery.py (GET /api/v1/me returns member/steward/nip05/email/passes; GET /api/v1/me/sessions)",
      "server/services/onboarding/belfry_onboarding/whois.py (POST /api/v1/whois for key classification)",
      "server/services/onboarding/belfry_onboarding/wallet_tokens.py (NIP-98 validator; sign kind 27235 with u/method/payload tags)",
      "server/services/onboarding/belfry_onboarding/holder_invites.py (NIP-98 authenticate on /api/*)",
    ],
    steps: [
      "Fetch rows from authenticated endpoints only (fail closed when there is no valid session): /api/v1/me for profile + passes, /api/v1/me/sessions for signer sessions, /api/v1/whois for other keys.",
      "Choose stable column order per dataset (profile: domain,pubkey,npub,auth_mode,nip05,email,member,steward,active_pass,pass_count; passes: id,state,tier,date_start,date_end,payment,tokens; sessions: application_name,redirect_origin,bunker_pubkey,client_pubkey,created_at,last_activity,activity_count).",
      "Serialize with escapeCsvField: null/undefined -> empty field; wrap in double quotes when the field contains comma, double quote, CR or LF; double any embedded quote; join cells with commas and records with CRLF; always write the header row.",
      "Serve downloads with Content-Type: text/csv; charset=utf-8 and Content-Disposition: attachment; filename=\"belfry-<dataset>.csv\"; do not include secrets or raw tokens in exports.",
      "In this MCP server call the export_data_csv tool (dataset defaults to summary) and parse the returned text as RFC 4180 CSV (CRLF line endings).",
    ],
    test_commands: [
      "npm test -- tests/csv.test.ts",
      "npm run typecheck",
      "npm test",
    ],
  },
];

// ── docs chunking ────────────────────────────────────────────────────────────
const SKIP_DOC_BASENAMES = new Set([
  "NEXT_STEPS.md",
  "slice-1-onboarding.md",
  "identity-membership-plan.md",
  "real-user-test.md",
  "plan-user-test-followups.md",
  "sealed-v2.md",
]);

function walkMarkdown(dir: string, relPrefix: string, maxDepth: number): string[] {
  const out: string[] = [];
  if (!existsSync(dir)) return out;
  const walk = (current: string, depth: number) => {
    let items: string[];
    try {
      items = readdirSync(current).sort();
    } catch {
      return;
    }
    for (const name of items) {
      if (name.startsWith(".") || name === "research" || name === "node_modules") continue;
      const full = join(current, name);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (depth < maxDepth) walk(full, depth + 1);
      } else if (name.endsWith(".md") && !SKIP_DOC_BASENAMES.has(name)) {
        out.push(`${relPrefix}/${relative(dir, full).split("\\").join("/")}`);
      }
    }
  };
  walk(dir, 0);
  return out;
}

function cleanMarkdownLine(line: string): string {
  return line
    .replace(/^\s*[-*+]\s+/, "")
    .replace(/^\s*\d+\.\s+/, "")
    .replace(/`{1,3}([^`]*)`{1,3}/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

function splitText(text: string, maxChars: number): string[] {
  const parts: string[] = [];
  let rest = text.trim();
  while (rest.length > maxChars) {
    let cut = rest.lastIndexOf(" ", maxChars);
    if (cut < Math.floor(maxChars * 0.5)) cut = maxChars;
    parts.push(rest.slice(0, cut).trim());
    rest = rest.slice(cut).trim();
  }
  if (rest) parts.push(rest);
  return parts;
}

function chunkMarkdown(relPath: string, content: string): DocChunk[] {
  const lines = content.split(/\r?\n/);
  const baseTitle = relPath.split("/").pop()?.replace(/\.md$/i, "") ?? relPath;
  const limitChunks = maxChunksFor(relPath);
  let title = baseTitle;
  let heading = baseTitle;
  let titleSet = false;
  let buffer: string[] = [];
  const chunks: DocChunk[] = [];
  let index = 0;

  const flush = () => {
    const raw = buffer
      .map((l) => l.replace(/^\s*(```|~~~).*$/, ""))
      .map(cleanMarkdownLine)
      .filter(Boolean)
      .join(" ")
      .replace(/\s+/g, " ")
      .trim();
    buffer = [];
    if (raw.length < 25) return;
    const parts = splitText(raw, MAX_CHUNK_CHARS).slice(0, MAX_PARTS_PER_HEADING);
    for (const part of parts) {
      if (index >= limitChunks) return;
      chunks.push({
        id: `${relPath}#${index}`,
        path: relPath,
        title,
        heading: heading || title,
        text: part,
      });
      index += 1;
    }
  };

  for (const line of lines) {
    const m = /^(#{1,4})\s+(.+?)\s*#*\s*$/.exec(line);
    if (m) {
      flush();
      const headingText = cleanMarkdownLine(m[2] ?? "").slice(0, 120);
      if (!titleSet && (m[1]?.length ?? 0) === 1) {
        title = headingText || baseTitle;
        titleSet = true;
      }
      heading = headingText || title;
      continue;
    }
    buffer.push(line);
  }
  flush();
  return chunks;
}

function collectDocs(reposDir: string): DocChunk[] {
  const specs: Array<{ relPath: string; file: string }> = [];
  const add = (relPath: string) => {
    const file = join(reposDir, relPath);
    if (existsSync(file) && statSync(file).isFile()) specs.push({ relPath, file });
  };
  // Server docs (contracts + requirements) and skills.
  const serverRel = "server";
  add("server/README.md");
  add("server/CLAUDE.md");
  add("server/CONTRIBUTING.md");
  add("server/infra/README.md");
  add("server/infra/DEPLOY.md");
  add("server/services/onboarding/README.md");
  add("server/services/signer/README.md");
  add("chat/README.md");
  add("chat/BELFRY-API.md");
  add("chat/CONTRIBUTING.md");
  for (const rel of walkMarkdown(join(reposDir, serverRel, "docs"), "server/docs", 2)) {
    add(rel);
  }
  for (const rel of walkMarkdown(join(reposDir, serverRel, "skills"), "server/skills", 2)) {
    add(rel);
  }
  // Deduplicate and sort deterministically.
  const seen = new Set<string>();
  const chunks: DocChunk[] = [];
  for (const spec of specs.sort((a, b) => a.relPath.localeCompare(b.relPath))) {
    if (seen.has(spec.relPath)) continue;
    seen.add(spec.relPath);
    let content: string;
    try {
      content = readFileSync(spec.file, "utf8");
    } catch {
      continue;
    }
    // Hard safety: skip anything that looks like private material regardless of path.
    if (/-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/.test(content)) continue;
    chunks.push(...chunkMarkdown(spec.relPath, content));
  }
  return chunks;
}

export interface BuildIndexOptions {
  reposDir?: string;
  outPath?: string;
}

export interface BuildIndexStats {
  outPath: string;
  filesIndexed: number;
  chunks: number;
  endpoints: number;
  subdomains: number;
  bytes: number;
}

export function buildIndexData(reposDir: string = DEFAULT_REPOS_DIR): IndexData {
  const architecture: ArchitectureInfo = {
    summary:
      "OpenBelfry gives a community its own digital belfry: identities, channels and direct messages, files, mail, events and website, run by the community itself. One Docker Compose project on one machine; a default install (install.sh) uses Belfry's own signer (SIGNER=belfry) and own SQLite register (REGISTER=belfry), the rnostr community relay, zooid NIP-29 groups relay, Blossom files, mail in/out, the console at belfry.<domain>, the web chat at chat.<domain> and the community website as an nsite on the apex.",
    stack: [
      "Onboarding service: FastAPI / Python >=3.12 at server/services/onboarding/belfry_onboarding (port 8100)",
      "Signer: Rust belfry-signer at server/services/signer (internal API signer-api:8200; NIP-46 on wss://bunker.<domain>)",
      "Community relay: rnostr (port 8080) at wss://relay.<domain> and wss://relay.members.<domain>",
      "Groups relay: zooid NIP-29 (port 3334) at wss://groups-relay.<domain>",
      "Bunker relay: keycast-relay (port 8080) at wss://bunker.<domain>",
      "Blossom file server behind blossom-gate at https://blossom.<domain>",
      "Web chat static build at https://chat.<domain> (source: /home/ivan/openbelfry/chat)",
      "Proxy: Caddy at server/infra/proxy/Caddyfile (TLS, rate limits, CSP, admin_only)",
      "Register: own SQLite (REGISTER=belfry); optional Odoo add-on (--odoo, shop.<domain>:8069)",
      "Optional OSV apps: calendar, vote, village (people/market/photos/programme), groups, git, wallet/mint/issuer/verifier, push-gateway",
    ],
    components: COMPONENTS,
    subdomains: parseCaddySubdomains(reposDir),
    auth: AUTH_SPEC,
    encryption: ENCRYPTION,
    key_rules: KEY_RULES,
    sources: [
      "server/CLAUDE.md",
      "server/README.md",
      "server/infra/proxy/Caddyfile",
      "server/infra/README.md",
      "server/services/onboarding/belfry_onboarding/connect.py",
      "server/services/onboarding/belfry_onboarding/appsignin.py",
      "server/services/onboarding/belfry_onboarding/discovery.py",
      "server/services/onboarding/belfry_onboarding/sessions.py",
      "server/services/onboarding/belfry_onboarding/whois.py",
      "server/services/onboarding/belfry_onboarding/mypass.py",
      "server/services/onboarding/belfry_onboarding/guardrails.py",
      "server/services/signer/README.md",
      "server/docs/encrypted.md",
      "server/docs/register.md",
      "server/skills/belfry-app/SKILL.md",
      "chat/BELFRY-API.md",
      "chat/src/config.ts",
    ],
  };

  const docs = collectDocs(reposDir);
  const index: IndexData = {
    version: 1,
    source_root: reposDir,
    architecture,
    repos: repoMaps(reposDir),
    endpoints: [...ENDPOINTS].sort((a, b) =>
      `${a.service}${a.host}${a.path}`.localeCompare(`${b.service}${b.host}${b.path}`),
    ),
    docs,
    recipes: RECIPES,
  };
  return index;
}

export function buildIndex(options: BuildIndexOptions = {}): BuildIndexStats {
  const reposDir = options.reposDir ?? process.env.OPENBELFRY_REPOS_DIR ?? DEFAULT_REPOS_DIR;
  const outPath = options.outPath ?? process.env.OPENBELFRY_INDEX_PATH ?? DEFAULT_OUT_PATH;
  const index = buildIndexData(reposDir);
  const filesIndexed = new Set(index.docs.map((c) => c.path)).size;
  mkdirSync(dirname(outPath), { recursive: true });
  const json = JSON.stringify(index);
  writeFileSync(outPath, json + "\n", "utf8");
  return {
    outPath,
    filesIndexed,
    chunks: index.docs.length,
    endpoints: index.endpoints.length,
    subdomains: index.architecture.subdomains.length,
    bytes: Buffer.byteLength(json + "\n", "utf8"),
  };
}
