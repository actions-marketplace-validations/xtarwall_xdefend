// XDefend front door: the trap settings for the Node fronts. The checks live in traps-core.js (pure, sync, shared by
// every runtime); this file adds what only Node has: reading the *_FILE settings and a synchronous sha256 for canary
// keys. A message never carries a canary key or a tripwire marker (only its position and length).
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { parseTraps, decoysSync, decoysAsync, LIMITS, PROXY_ONLY, DEFAULT_HONEY_HEADER } from "./traps-core.js";

export { parseTraps, decoysSync, decoysAsync, LIMITS, PROXY_ONLY, DEFAULT_HONEY_HEADER };

/** sha256 hex of a string's UTF-8 bytes: the same as the library's canarySha256, synchronously (a test checks it) */
export const sha256Hex = (v) => createHash("sha256").update(String(v), "utf8").digest("hex");

/** the trap settings with the decoy guard built (plain canary keys hashed, then dropped), synchronously.
 *  front: "proxy" | "auth" | "function" (Lambda, Cloud Functions, Azure Functions). Throws on a bad value.
 *  @returns {{ guardOptions: object, tripwire: null | { markers: string[], maxScan: number, onTimeout: "open"|"closed" }, honey: null | { header: string }, summary: object }} */
export function trapOptionsSync(env = {}, front = "proxy") {
  const t = parseTraps(env, { front, readFile: readFileSync });
  const decoys = decoysSync(t.decoys, sha256Hex);
  return { guardOptions: decoys ? { ...t.guardOptions, decoys } : t.guardOptions, tripwire: t.tripwire, honey: t.honey, summary: t.summary };
}

/**
 * Read and check the trap settings (the proxy's and forward-auth's entry point; kept async for its callers).
 * @param {Record<string, string | undefined>} env
 * @param {"proxy"|"auth"} [front]
 */
export async function trapOptions(env = {}, front = "proxy") {
  if (front !== "proxy" && front !== "auth") throw new Error(`xdefend: trapOptions: front must be "proxy" or "auth"`);
  return trapOptionsSync(env, front);
}
