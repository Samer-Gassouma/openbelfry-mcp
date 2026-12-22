#!/usr/bin/env tsx
/** Thin CLI wrapper around src/index/builder.ts. Run: npm run index */
import { buildIndex, DEFAULT_REPOS_DIR } from "../src/index/builder.js";

function argValue(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && process.argv[idx + 1]) return process.argv[idx + 1];
  const prefixed = process.argv.find((a) => a.startsWith(`${flag}=`));
  return prefixed ? prefixed.slice(flag.length + 1) : undefined;
}

const reposDir = argValue("--repos-dir") ?? process.env.OPENBELFRY_REPOS_DIR ?? DEFAULT_REPOS_DIR;
const outPath = argValue("--out");
const stats = buildIndex({ reposDir, outPath });
const kb = (stats.bytes / 1024).toFixed(1);
console.log(
  `Built ${stats.outPath}: ${stats.filesIndexed} docs files, ${stats.chunks} chunks, ` +
    `${stats.endpoints} endpoints, ${stats.subdomains} subdomains, ${kb} KB`,
);
