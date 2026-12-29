// Type declarations for @xtarwall/xdefend-console, written by hand from console.js. The reporter shapes match
// LiveReporter and DecoyReporter in @xtarwall/xdefend's typings.

export interface ConsoleReporterOptions {
  /** https://<your console>; http:// only for localhost, 127.0.0.1 or [::1] (development), else it throws */
  consoleUrl: string;
  /** your organization id (UUID) */
  orgId: string;
  /** base64url, at least 32 bytes; keep it on the server */
  tripKey: string;
  /** how often to pull mode and blocklist from the console (default 30; 0 = never) */
  pullSeconds?: number;
  /** per console call (default 3000) */
  timeoutMs?: number;
  /** console calls at once (default 16) */
  maxInFlight?: number;
  /** repeats of one (rule, action, source) within this window ride along as a count (default 5000) */
  coalesceMs?: number;
  fetch?: typeof fetch;
  now?: () => number;
  /** default: the guard's onError */
  onError?: (e: unknown) => void;
  /** send TripBuffer releases to <console>/api/defend/trip-release (default false: tripRelease() rejects, sends nothing) */
  tripRelease?: boolean;
  /** how a 429 retry waits (tests); default a timer */
  sleep?: (ms: number) => Promise<void>;
}

/** one TripBuffer release (what an engine TripBuffer hands its `send`); other fields are dropped before sending. */
export interface TripRelease {
  orgId: string;
  bufferId: string;
  trip: { seq: number; action: "defend.incident_opened" | "decoy.tripped"; sourceKeySha256: string; source: { ip: string; asn: number | null; country: string | null } };
  rows: unknown[];
}

export interface ConsoleReporter {
  /** called once by the guard it is passed to (one reporter per guard) */
  attach(sink: { apply(answer: { mode?: unknown; disable?: unknown; block?: unknown; blockSeconds?: unknown; slam?: unknown }): void; onError?(e: unknown): void }): void;
  event(ruleId: string, action: string, source: { ip?: string; asn?: number; country?: string; userAgent?: string; method?: string; path: string }): Promise<unknown> | undefined;
  tick(): Promise<unknown> | undefined;
  pull(): Promise<unknown> | null;
  /** wait at most timeoutMs (default 5000) for queued, retrying and in-flight reports; true when idle, false at the deadline. */
  drain(timeoutMs?: number): Promise<boolean>;
  /** a slam action the guard hands over ("rule_slammed" or "slam_blocked"), sent as a minimal signed event to
   *  <console>/api/defend/trap; any other kind is ignored */
  /** W13U-x6: one signed release to <console>/api/defend/trip-release (header x-xtarwall-defend-org, 429 retried up to 3
   *  times after retryAfterSeconds); resolves once recorded, rejects on anything else (401: re-pull the trip key) */
  tripRelease(release: TripRelease): Promise<{ releaseId: string; dropped: number; pathCut: number }>;
  trap(kind: "rule_slammed" | "slam_blocked", info: { ip?: string; asn?: number; country?: string; userAgent?: string; method?: string; path?: string | null; ref?: string | null; count?: number }): Promise<number> | undefined;
}

export interface DecoyReporterOptions {
  /** https://<your console>/api/decoy/trip; http:// only for localhost, 127.0.0.1 or [::1] (development), else it throws */
  reportUrl: string;
  /** your organization id (UUID) */
  orgId: string;
  /** base64url, at least 32 bytes; keep it on the server */
  tripKey: string;
  fetch?: typeof fetch;
  now?: () => number;
  onError?: (e: unknown) => void;
  /** retries of a report the console answers 429 / 5xx or cannot be reached (default 4, max 4) */
  maxRetries?: number;
  sleep?: (ms: number) => Promise<void>;
  /** repeats of one (decoy, source key) within this window are not sent again (default 5000, 0..60000; 0 = every touch) */
  coalesceMs?: number;
}

export interface DecoyReporter {
  /** report one touch (signed); resolves to the console's HTTP status, or 0 when it could not be reached */
  trip(decoyId: string, req: { method?: string; url?: string; path?: string; headers?: any; ip?: string; asn?: number; country?: string }): Promise<number>;
}

export declare function createConsoleReporter(opts: ConsoleReporterOptions): ConsoleReporter;
export declare function createDecoyReporter(opts: DecoyReporterOptions): DecoyReporter;
/** the live-defense key is HMAC-SHA256(trip key, DEFEND_KEY_CONTEXT) */
export declare const DEFEND_KEY_CONTEXT: string;
export declare const DEFEND_SIGNATURE_HEADER: string;
export declare const DECOY_SIGNATURE_HEADER: string;
