import { describe, expect, it } from "vitest";
import {
  Bm25Index,
  compactExcerpt,
  formatSearchHits,
  loadIndex,
  tokenize,
} from "../src/index/loader.js";
import type { DocChunk } from "../src/index/schema.js";

const chunks: DocChunk[] = [
  {
    id: "a#0",
    path: "server/docs/encrypted.md",
    title: "Encrypted conversations",
    heading: "Conversation key",
    text: "Every conversation has one conversation key pair. Messages are encrypted for the conversation key public half.",
  },
  {
    id: "b#0",
    path: "server/docs/register.md",
    title: "The register",
    heading: "Membership without Odoo",
    text: "A membership is free and has no invoice. The register keeps people, passes, invites and applications.",
  },
  {
    id: "c#0",
    path: "server/docs/mail.md",
    title: "Mail",
    heading: "Sign-in codes",
    text: "A six digit code is mailed to the member address and expires after ten minutes.",
  },
  {
    id: "d#0",
    path: "server/docs/connect.md",
    title: "Sign in with domain",
    heading: "OAuth token exchange",
    text: "Exchange the authorization code with the PKCE code_verifier at connect/token; the answer carries a bunker_url.",
  },
];

describe("BM25 search", () => {
  it("tokenizes lowercase alphanumeric terms", () => {
    expect(tokenize("Hello, World! code_verifier 123")).toEqual([
      "hello",
      "world",
      "code_verifier",
      "123",
    ]);
  });

  it("ranks the most relevant chunk first and respects limit", () => {
    const index = new Bm25Index(chunks);
    const hits = index.search("conversation key encrypted", 2);
    expect(hits.length).toBe(1);
    expect(hits[0]?.path).toBe("server/docs/encrypted.md");
    expect(hits[0]?.score).toBeGreaterThan(0);
    const tokenHits = index.search("token exchange PKCE code_verifier", 5);
    expect(tokenHits[0]?.path).toBe("server/docs/connect.md");
    expect(tokenHits.length).toBeLessThanOrEqual(5);
    // limit is respected
    expect(index.search("code member register", 1).length).toBe(1);
  });

  it("returns no hits for unknown terms", () => {
    const index = new Bm25Index(chunks);
    expect(index.search("zzzzunknownzzzz", 5)).toEqual([]);
    expect(index.search("", 5)).toEqual([]);
  });

  it("boosts heading/title matches over body-only matches", () => {
    const testChunks: DocChunk[] = [
      {
        id: "body#0",
        path: "docs/body.md",
        title: "Other",
        heading: "Misc",
        text: "The word zebra appears once in the body text.",
      },
      {
        id: "title#0",
        path: "docs/title.md",
        title: "Zebra handbook",
        heading: "Zebra",
        text: "This covers stripes and animals.",
      },
    ];
    const index = new Bm25Index(testChunks);
    const hits = index.search("zebra", 5);
    expect(hits[0]?.path).toBe("docs/title.md");
  });
});

describe("compact excerpts and formatting", () => {
  it("caps excerpts at the requested length and centers on a query term", () => {
    const long =
      "alpha beta gamma ".repeat(60) + "conversation key secret " + "omega delta ".repeat(60);
    const excerpt = compactExcerpt(long, ["conversation"], 120);
    expect(excerpt.length).toBeLessThanOrEqual(120);
    expect(excerpt).toContain("conversation");
    expect(excerpt.startsWith("…") || excerpt.endsWith("…")).toBe(true);
  });

  it("never exceeds maxExcerpt for tiny text or unknown terms", () => {
    expect(compactExcerpt("short text", ["missing"], 100).length).toBeLessThanOrEqual(100);
    const long = "x".repeat(500);
    expect(compactExcerpt(long, ["x"], 80).length).toBeLessThanOrEqual(80);
    expect(compactExcerpt(long, ["missing"], 80).length).toBeLessThanOrEqual(80);
  });

  it("formats compact hits with path, heading, score and excerpt", () => {
    const index = new Bm25Index(chunks);
    const hits = index.search("conversation key", 3, 240);
    const formatted = formatSearchHits(hits);
    expect(formatted).toContain("server/docs/encrypted.md");
    expect(formatted).toContain("Conversation key");
    expect(formatted).toMatch(/score \d+\.\d{3}/);
    expect(formatSearchHits([])).toContain("No matching docs");
  });
});

describe("generated real index", () => {
  it("loads data/index.json with grounded docs, endpoints and recipes", () => {
    const index = loadIndex();
    expect(index.docs.length).toBeGreaterThan(100);
    expect(index.endpoints.length).toBeGreaterThan(20);
    expect(index.architecture.subdomains.length).toBeGreaterThan(10);
    expect(index.recipes.map((r) => r.task).sort()).toEqual([
      "add-chat-tab",
      "add-onboarding-endpoint",
      "export-csv",
      "integrate-belfry-signin",
    ]);
    const bm25 = new Bm25Index(index.docs);
    const encrypted = bm25.search("encrypted conversation key format 3", 5, 240);
    expect(encrypted.length).toBeGreaterThan(0);
    expect(encrypted.some((h) => h.path.includes("encrypted"))).toBe(true);
    for (const hit of encrypted) {
      expect(hit.excerpt.length).toBeLessThanOrEqual(240);
    }
    const signin = bm25.search("sign in with belfry PKCE S256 connect token", 5, 240);
    expect(signin.some((h) => h.path.includes("belfry-app") || h.path.includes("connect"))).toBe(true);
  });
});
