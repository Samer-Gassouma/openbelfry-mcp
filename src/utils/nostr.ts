/**
 * Small Nostr helpers: hex/npub conversion and NIP-98 (kind 27235) authorization events.
 * No private key ever leaves memory; keys are only used from the session file when the
 * user explicitly configured one for headless NIP-98 signing.
 */
import { schnorr } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";

const HEX_RE = /^[0-9a-f]+$/i;

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !HEX_RE.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function sha256Bytes(data: Uint8Array | string): Uint8Array {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return sha256(bytes);
}

export function sha256Hex(data: Uint8Array | string): string {
  return bytesToHex(sha256Bytes(data));
}

// ── bech32 (NIP-19 npub) ──────────────────────────────────────────────────────────────────
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function bech32Polymod(values: number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk = (chk ^ GEN[i]!) >>> 0;
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const ch of hrp) out.push(ch.charCodeAt(0) >> 5);
  out.push(0);
  for (const ch of hrp) out.push(ch.charCodeAt(0) & 31);
  return out;
}

function convertBits(data: Uint8Array | number[], from: number, to: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >> from !== 0) throw new Error("Invalid bech32 data");
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      ret.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) ret.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    throw new Error("Invalid bech32 padding");
  }
  return ret;
}

export function bech32Encode(hrp: string, data: Uint8Array): string {
  const words = convertBits(data, 8, 5, true);
  const checksum = bech32Polymod([...bech32HrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  const chars: string[] = [];
  for (const w of words) chars.push(BECH32_CHARSET[w]!);
  for (let i = 0; i < 6; i++) {
    chars.push(BECH32_CHARSET[(checksum >>> (5 * (5 - i))) & 31]!);
  }
  return `${hrp}1${chars.join("")}`;
}

/** Convert a 32-byte hex public key to its NIP-19 npub form. Returns null for invalid input. */
export function hexToNpub(pubkeyHex: string): string | null {
  try {
    const clean = pubkeyHex.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) return null;
    return bech32Encode("npub", hexToBytes(clean));
  } catch {
    return null;
  }
}

/** Decode an npub to 32-byte hex. Returns null when the value is not a valid npub. */
export function npubToHex(npub: string): string | null {
  try {
    const lower = npub.trim().toLowerCase();
    const sep = lower.lastIndexOf("1");
    if (sep < 1 || lower.slice(0, sep) !== "npub") return null;
    const words: number[] = [];
    for (const ch of lower.slice(sep + 1)) {
      const idx = BECH32_CHARSET.indexOf(ch);
      if (idx === -1) return null;
      words.push(idx);
    }
    if (words.length < 7) return null;
    const payload = words.slice(0, -6);
    const bytes = convertBits(payload, 5, 8, false);
    const hex = bytesToHex(Uint8Array.from(bytes));
    return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
  } catch {
    return null;
  }
}

// ── NIP-98 ────────────────────────────────────────────────────────────────────────────────
export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export function eventId(event: Omit<NostrEvent, "id" | "sig">): string {
  const serialized = JSON.stringify([
    0,
    event.pubkey,
    event.created_at,
    event.kind,
    event.tags,
    event.content,
  ]);
  return sha256Hex(serialized);
}

export interface Nip98Params {
  secretKeyHex: string;
  method: string;
  url: string;
  body?: string | Uint8Array;
  createdAt?: number;
}

/**
 * Build and sign a NIP-98 Authorization event (kind 27235) per the Belfry validator
 * (`wallet_tokens.check_nip98`): kind 27235, `u` and `method` tags, optional `payload`
 * SHA-256 tag, and created_at within 60 seconds.
 */
export function signNip98Event(params: Nip98Params): NostrEvent {
  const secret = hexToBytes(params.secretKeyHex);
  if (secret.length !== 32) throw new Error("NIP-98 secret key must be 32 bytes (64 hex chars)");
  const pubkey = bytesToHex(schnorr.getPublicKey(secret));
  const created_at = params.createdAt ?? Math.floor(Date.now() / 1000);
  const tags: string[][] = [
    ["u", params.url],
    ["method", params.method.toUpperCase()],
  ];
  if (params.body !== undefined) {
    const bytes =
      typeof params.body === "string" ? new TextEncoder().encode(params.body) : params.body;
    if (bytes.length > 0) tags.push(["payload", bytesToHex(sha256(bytes))]);
  }
  const base = { pubkey, created_at, kind: 27235, tags, content: "" };
  const id = eventId(base);
  const sig = bytesToHex(schnorr.sign(hexToBytes(id), secret));
  return { ...base, id, sig };
}

/** Encode a signed event as the HTTP header value expected by Belfry: `Nostr <base64>`. */
export function nip98Authorization(event: NostrEvent): string {
  const json = JSON.stringify(event);
  const b64 =
    typeof Buffer !== "undefined"
      ? Buffer.from(json, "utf8").toString("base64")
      : btoa(unescape(encodeURIComponent(json)));
  return `Nostr ${b64}`;
}
