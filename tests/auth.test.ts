import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { chmodSync, existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AuthError,
  clearSession,
  generateCodeChallenge,
  generateCodeVerifier,
  generateState,
  hasCredentials,
  isExpired,
  loadSession,
  normalizeBelfryInput,
  requireSession,
  resolveBelfryDomain,
  setupCommand,
  saveSession,
  sessionPath,
  type BelfrySession,
} from "../src/auth/session.js";

const originalPath = process.env.OPENBELFRY_SESSION_PATH;
let tempDir: string;

function baseSession(overrides: Partial<BelfrySession> = {}): BelfrySession {
  return {
    version: 1,
    domain: "belfry.example",
    belfryOrigin: "https://belfry.example",
    apiBaseUrl: "https://belfry.belfry.example/api/v1",
    mode: "oauth",
    pubkey: "ab".repeat(32),
    npub: "npub1placeholder",
    accessToken: "secret-token-value",
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    createdAt: new Date().toISOString(),
    ...overrides,
  };
}

beforeEach(() => {
  tempDir = mkdtempSync(join(tmpdir(), "openbelfry-auth-"));
  process.env.OPENBELFRY_SESSION_PATH = join(tempDir, "nested", "session.json");
});

afterEach(() => {
  if (originalPath === undefined) delete process.env.OPENBELFRY_SESSION_PATH;
  else process.env.OPENBELFRY_SESSION_PATH = originalPath;
  try {
    chmodSync(tempDir, 0o700);
  } catch {
    // ignore
  }
});

describe("Belfry domain resolution and setup command", () => {
  const originalDomain = process.env.OPENBELFRY_DOMAIN;
  afterEach(() => {
    if (originalDomain === undefined) delete process.env.OPENBELFRY_DOMAIN;
    else process.env.OPENBELFRY_DOMAIN = originalDomain;
  });

  it("defaults to valleyofthecommons.com", () => {
    delete process.env.OPENBELFRY_DOMAIN;
    expect(resolveBelfryDomain()).toBe("valleyofthecommons.com");
    expect(resolveBelfryDomain(undefined)).toBe("valleyofthecommons.com");
    expect(setupCommand()).toBe("openbelfry-mcp setup");
    expect(setupCommand("valleyofthecommons.com")).toBe("openbelfry-mcp setup");
  });

  it("respects OPENBELFRY_DOMAIN when no --belfry flag is given", () => {
    delete process.env.OPENBELFRY_DOMAIN;
    process.env.OPENBELFRY_DOMAIN = "  selfhosted.example  ";
    expect(resolveBelfryDomain()).toBe("selfhosted.example");
    expect(setupCommand("selfhosted.example")).toBe("openbelfry-mcp setup --belfry selfhosted.example");
  });

  it("prefers the --belfry override over OPENBELFRY_DOMAIN", () => {
    process.env.OPENBELFRY_DOMAIN = "env.example";
    expect(resolveBelfryDomain("flag.example")).toBe("flag.example");
    expect(resolveBelfryDomain("  ")).toBe("env.example");
  });
});

describe("PKCE S256", () => {
  it("matches the RFC 7636 Appendix B test vector", () => {
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    expect(generateCodeChallenge(verifier)).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("generates valid, unique verifiers (43-128 base64url chars)", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const verifier = generateCodeVerifier();
      expect(verifier).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
      expect(verifier.length).toBe(64);
      expect(seen.has(verifier)).toBe(false);
      seen.add(verifier);
      const challenge = generateCodeChallenge(verifier);
      expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    }
  });

  it("generates random state values", () => {
    const a = generateState();
    const b = generateState();
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]{16,}$/);
  });
});

describe("session storage", () => {
  it("respects OPENBELFRY_SESSION_PATH", () => {
    expect(sessionPath()).toBe(process.env.OPENBELFRY_SESSION_PATH);
  });

  it("saves with 0600 permissions and loads back", () => {
    const session = baseSession();
    const file = saveSession(session);
    expect(file).toBe(process.env.OPENBELFRY_SESSION_PATH);
    expect(existsSync(file)).toBe(true);
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(statSync(join(tempDir, "nested")).mode & 0o777).toBe(0o700);
    const raw = JSON.parse(readFileSync(file, "utf8")) as BelfrySession;
    expect(raw.accessToken).toBe("secret-token-value");
    const loaded = loadSession();
    expect(loaded).not.toBeNull();
    expect(loaded?.domain).toBe("belfry.example");
    expect(loaded?.pubkey).toBe("ab".repeat(32));
    expect(loaded?.expiresAt).toBe(session.expiresAt);
  });

  it("returns null when no session file exists", () => {
    expect(loadSession()).toBeNull();
  });

  it("clears the session file", () => {
    saveSession(baseSession());
    expect(loadSession()).not.toBeNull();
    clearSession();
    expect(loadSession()).toBeNull();
    expect(() => clearSession()).not.toThrow();
  });

  it("rejects malformed JSON and invalid shapes", () => {
    const file = process.env.OPENBELFRY_SESSION_PATH!;
    saveSession(baseSession());
    writeFileSync(file, "{ not json", { mode: 0o600 });
    expect(() => loadSession()).toThrow(AuthError);
    writeFileSync(file, JSON.stringify({ version: 1 }), { mode: 0o600 });
    expect(() => loadSession()).toThrow(AuthError);
  });

  it("redacts derived npub from pubkey on load when missing", () => {
    const file = process.env.OPENBELFRY_SESSION_PATH!;
    saveSession(baseSession({ npub: undefined }));
    const raw = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
    delete raw.npub;
    writeFileSync(file, JSON.stringify(raw), { mode: 0o600 });
    const loaded = loadSession();
    expect(loaded?.npub).toMatch(/^npub1/);
  });
});

describe("expiry and fail-closed requireSession", () => {
  it("detects expiry timestamps", () => {
    const now = Date.parse("2026-12-21T12:00:00Z");
    expect(isExpired(baseSession({ expiresAt: "2026-12-21T12:00:01Z" }), now)).toBe(false);
    expect(isExpired(baseSession({ expiresAt: "2026-12-21T11:59:59Z" }), now)).toBe(true);
    expect(isExpired(baseSession({ expiresAt: "not-a-date" }), now)).toBe(true);
    expect(isExpired(baseSession({ expiresAt: undefined }), now)).toBe(false);
  });

  it("fails closed with no session", () => {
    expect(() => requireSession()).toThrow(AuthError);
    try {
      requireSession();
    } catch (error) {
      expect((error as AuthError).code).toBe("not_authenticated");
      expect((error as Error).message).toContain("openbelfry-mcp setup");
      expect((error as Error).message).toContain("--belfry");
    }
  });

  it("fails closed with an expired session and includes login instructions", () => {
    saveSession(baseSession({ expiresAt: new Date(Date.now() - 60_000).toISOString() }));
    expect(() => requireSession()).toThrow(AuthError);
    try {
      requireSession();
    } catch (error) {
      expect((error as AuthError).code).toBe("expired");
      expect((error as Error).message).toContain("expired");
      expect((error as Error).message).toContain("openbelfry-mcp setup --belfry belfry.example");
    }
  });

  it("passes with a valid unexpired session", () => {
    saveSession(baseSession());
    const session = requireSession();
    expect(session.domain).toBe("belfry.example");
    expect(hasCredentials(session)).toBe(true);
  });

  it("fails closed when session has no credentials", () => {
    saveSession(
      baseSession({
        accessToken: undefined,
        nip98SecretKey: undefined,
        bunkerUrl: undefined,
        pubkey: undefined,
      }),
    );
    expect(() => requireSession()).toThrow(/no usable credentials/);
  });

  it("accepts headless NIP-98 signing key as credentials", () => {
    saveSession(
      baseSession({
        mode: "headless",
        accessToken: undefined,
        pubkey: undefined,
        nip98SecretKey: "cd".repeat(32),
      }),
    );
    expect(hasCredentials(requireSession())).toBe(true);
  });
});

describe("normalizeBelfryInput", () => {
  it("handles bare domains and full URLs", () => {
    expect(normalizeBelfryInput("belfry.sh")).toEqual({
      domain: "belfry.sh",
      origin: "https://belfry.sh",
    });
    expect(normalizeBelfryInput("https://belfry.sh/")).toEqual({
      domain: "belfry.sh",
      origin: "https://belfry.sh",
    });
    expect(normalizeBelfryInput("http://127.0.0.1:9000")).toEqual({
      domain: "127.0.0.1",
      origin: "http://127.0.0.1:9000",
    });
  });
});
