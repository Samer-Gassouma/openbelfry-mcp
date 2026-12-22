/** Loads data/index.json and provides fast in-memory BM25 search over docs chunks. */
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { DocChunk, IndexData } from "./schema.js";

export const DEFAULT_INDEX_PATH = fileURLToPath(new URL("../../data/index.json", import.meta.url));

export function resolveIndexPath(indexPath?: string): string {
  return indexPath ?? process.env.OPENBELFRY_INDEX_PATH ?? DEFAULT_INDEX_PATH;
}

let cached: { path: string; data: IndexData } | null = null;

export function clearIndexCache(): void {
  cached = null;
}

/** Load the generated context index. Throws a clear error when it has not been built yet. */
export function loadIndex(indexPath?: string): IndexData {
  const path = resolveIndexPath(indexPath);
  if (cached && cached.path === path) return cached.data;
  if (!existsSync(path)) {
    throw new Error(
      `Context index not found at ${path}. Run "npm run index" to generate data/index.json from the OpenBelfry repos.`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    throw new Error(`Context index at ${path} is not valid JSON: ${(error as Error).message}`);
  }
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    !Array.isArray((parsed as IndexData).docs) ||
    !Array.isArray((parsed as IndexData).endpoints) ||
    typeof (parsed as IndexData).architecture !== "object"
  ) {
    throw new Error(`Context index at ${path} has an unexpected shape. Re-run "npm run index".`);
  }
  cached = { path, data: parsed as IndexData };
  return cached.data;
}

// ── BM25 ──────────────────────────────────────────────────────────────────────────────────
export function tokenize(text: string): string[] {
  const matches = text.toLowerCase().match(/[a-z0-9_]+/g);
  if (!matches) return [];
  return matches.filter((t) => t.length >= 2);
}

export interface SearchHit {
  id: string;
  path: string;
  title: string;
  heading: string;
  score: number;
  excerpt: string;
}

interface IndexedChunk {
  chunk: DocChunk;
  tf: Map<string, number>;
  length: number;
}

export interface Bm25Options {
  k1?: number;
  b?: number;
}

export class Bm25Index {
  private readonly docs: IndexedChunk[] = [];
  private readonly df = new Map<string, number>();
  private readonly avgdl: number;
  private readonly k1: number;
  private readonly b: number;

  constructor(chunks: readonly DocChunk[], options: Bm25Options = {}) {
    this.k1 = options.k1 ?? 1.5;
    this.b = options.b ?? 0.75;
    let totalLength = 0;
    const df = new Map<string, number>();
    for (const chunk of chunks) {
      const tf = new Map<string, number>();
      // Title + heading are weighted (heading twice) so section titles rank strongly.
      const tokens = [
        ...tokenize(chunk.path ?? ""),
        ...tokenize(chunk.title ?? ""),
        ...tokenize(chunk.heading ?? ""),
        ...tokenize(chunk.heading ?? ""),
        ...tokenize(chunk.text ?? ""),
      ];
      for (const token of tokens) tf.set(token, (tf.get(token) ?? 0) + 1);
      for (const token of tf.keys()) df.set(token, (df.get(token) ?? 0) + 1);
      this.docs.push({ chunk, tf, length: tokens.length });
      totalLength += tokens.length;
    }
    this.df = df;
    this.avgdl = this.docs.length > 0 ? totalLength / this.docs.length : 0;
  }

  get size(): number {
    return this.docs.length;
  }

  search(query: string, limit = 5, maxExcerpt = 240): SearchHit[] {
    const terms = [...new Set(tokenize(query))];
    if (terms.length === 0 || this.docs.length === 0) return [];
    const n = this.docs.length;
    const idf = new Map<string, number>();
    for (const term of terms) {
      const freq = this.df.get(term) ?? 0;
      if (freq === 0) continue;
      idf.set(term, Math.log(1 + (n - freq + 0.5) / (freq + 0.5)));
    }
    if (idf.size === 0) return [];
    const maxResults = Math.max(1, Math.min(20, Math.trunc(limit || 5)));
    const scored: Array<{ chunk: DocChunk; score: number }> = [];
    for (const doc of this.docs) {
      let score = 0;
      const norm = 1 - this.b + (this.b * doc.length) / (this.avgdl || 1);
      for (const [term, idfValue] of idf) {
        const tf = doc.tf.get(term) ?? 0;
        if (tf === 0) continue;
        score += idfValue * ((tf * (this.k1 + 1)) / (tf + this.k1 * norm));
      }
      if (score > 0) scored.push({ chunk: doc.chunk, score });
    }
    scored.sort((a, b) => b.score - a.score || a.chunk.id.localeCompare(b.chunk.id));
    const excerptLimit = Math.max(10, Math.min(2000, Math.trunc(maxExcerpt || 240)));
    return scored.slice(0, maxResults).map((item) => ({
      id: item.chunk.id,
      path: item.chunk.path,
      title: item.chunk.title,
      heading: item.chunk.heading,
      score: item.score,
      excerpt: compactExcerpt(item.chunk.text, terms, excerptLimit),
    }));
  }
}

/** Build a compact excerpt of at most maxChars characters around the first query term. */
export function compactExcerpt(text: string, queryTerms: readonly string[], maxChars = 240): string {
  const clean = text.replace(/\s+/g, " ").trim();
  const limit = Math.max(10, Math.min(2000, Math.trunc(maxChars || 240)));
  if (clean.length <= limit) return clean;
  const lower = clean.toLowerCase();
  let idx = -1;
  for (const term of queryTerms) {
    if (!term) continue;
    const at = lower.indexOf(term.toLowerCase());
    if (at !== -1 && (idx === -1 || at < idx)) idx = at;
  }
  let start = idx > Math.floor(limit * 0.35) ? idx - Math.floor(limit * 0.35) : 0;
  if (start > 0) {
    const space = clean.indexOf(" ", start);
    if (space !== -1 && space < start + 24) start = space + 1;
  }
  const prefix = start > 0 ? "…" : "";
  let end = Math.min(clean.length, start + limit);
  const suffix = end < clean.length ? "…" : "";
  const avail = Math.max(1, limit - prefix.length - suffix.length);
  end = Math.min(end, start + avail);
  if (end < clean.length) {
    const space = clean.lastIndexOf(" ", end);
    if (space > start + Math.floor(avail * 0.5)) end = space;
  }
  const body = clean.slice(start, end).trim();
  let out = `${prefix}${body}${suffix}`;
  if (out.length > limit) out = out.slice(0, limit);
  return out;
}

/** Compact text format for search_docs results (one block per hit). */
export function formatSearchHits(hits: readonly SearchHit[]): string {
  if (hits.length === 0) return "No matching docs. Try shorter keywords (e.g. encrypted format, connect token, whois).";
  return hits
    .map(
      (hit, i) =>
        `[${i + 1}] ${hit.path} — ${hit.heading} (score ${hit.score.toFixed(3)})\n${hit.excerpt}`,
    )
    .join("\n\n");
}
