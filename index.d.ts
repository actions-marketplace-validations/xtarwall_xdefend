// Type declarations for @xtarwall/xdefend, written by hand from guard.js, rules.js and client.js.

/** What the guard and the rules read from one request. `headers` may be a plain object (node:http) or a Headers. */
export interface RequestInfo {
  method?: string;
  /** a path with query (`/a?b=c`) or an absolute URL */
  url?: string;
  path?: string;
  headers?: Record<string, string | string[] | undefined> | Headers;
  ip?: string;
  asn?: number;
  country?: string;
  /** a parsed body object, or a body text; read only when body inspection is on */
  body?: unknown;
  /** set by a raw-multipart adapter when the body held a part it could not fully inspect (opaque binary); with
   *  strictUploads on, the guard refuses the request (block mode) after every rule. The JS core never sets it. */
  unscanned?: boolean;
  /** set by a caller that did not read the body whole (front/ adapters: past maxBody, still content-encoded, a charset
   *  it cannot decode, two Content-Type values; the built-in Worker: past maxBody or not read): a slammed body-reading
   *  rule refuses the request (403) in any mode. Nothing else reads it. */
  bodyTruncated?: boolean;
}

/** The request context the rules read (built once per request by requestContext). */
export interface RequestContext {
  method: string;
  /** the path, percent-decoded once, leniently */
  path: string;
  /** the query, each key and value decoded on its own and rejoined */
  query: string;
  params: [string, string | null][];
  /** each raw '&' part that holds a '=', decoded whole */
  parts: string[];
  /** true when the raw URL carries an encoding no browser produces (overlong UTF-8, %u00XX) */
  malformed: boolean;
  header: (name: string) => string;
  /** the body as JSON text, at most maxBody characters, or "" */
  body: string;
  bodyObj?: unknown;
  /** true when the body text was cut at maxBody (a rule reading `body` saw only its head), or the body was not read as text at all (raw bytes, or an object JSON.stringify could not write) */
  truncated: boolean;
}

export interface Rule {
  id: string;
  family: string;
  title: string;
  test: (c: RequestContext) => boolean;
}

export declare const RULES: Rule[];
export declare const RULE_IDS: string[];
/** the rules an organization may switch off from its console (honoured only from a verified, signed pull) */
export declare const CONSOLE_TOGGLES: readonly string[];
export declare function requestContext(info: RequestInfo, opts?: { inspectBody?: boolean; maxBody?: number }): RequestContext;
/** the first rule the request matches, or null */
export declare function matchRules(ctx: RequestContext, rules?: Rule[]): Rule | null;

/** basic: true = a canary that came in HTTP Basic credentials (contain then evicts or isolates only for a same-origin
 *  script request) */
export interface DecoyHit { decoyId: string; kind: "route" | "canary"; basic?: true; /** canary only, when configured */ location?: CanaryLocation }

/** where a canary was planted (operator config, never read from a request): docs/CANARY-LOCATIONS.md */
export type CanaryLocation = "env_file" | "client_bundle" | "html_comment" | "api_response" | "db_row" | "log_line" | "config_repo" | "ci_secret";
/** the closed list of canary locations; any other location is refused when the decoy guard is built */
export declare const CANARY_LOCATIONS: readonly CanaryLocation[];

/** what a decoy guard hands a touch to: createDecoyReporter(...) from @xtarwall/xdefend-console */
export interface DecoyReporter {
  /** report one touch; resolves to the console's HTTP status, or 0 when it could not be reached */
  trip(decoyId: string, req: RequestInfo): Promise<number>;
}

export interface DecoyGuardOptions {
  routes?: { decoyId: string; path: string }[];
  /** sha256 hex of each canary value you planted (canarySha256(value)); location (optional) = where it was planted,
   *  one of CANARY_LOCATIONS (anything else throws here, at config time; the same sha256 with two locations throws) */
  canaries?: { decoyId: string; sha256: string; location?: CanaryLocation }[];
  records?: { decoyId: string; ref: string }[];
  /** match decoy routes case-insensitively too (IIS, case-insensitive routers); default false. The front door turns it on. */
  ignoreCase?: boolean;
  /** default ["authorization", "x-api-key"] */
  credentialHeaders?: string[];
  /** 0 (default) = never block; otherwise hold a decoy toucher's IP with 403 in this process for that long (max 86,400) */
  blockSeconds?: number;
  /** none (default) = touches are answered locally and nothing is sent */
  reporter?: DecoyReporter;
  now?: () => number;
  onError?: (e: unknown) => void;
}

export type NodeMiddleware = (req: any, res: any, next: () => void) => void;
export type WorkerHandler = (request: Request, env?: any, ctx?: { waitUntil(p: Promise<unknown>): void }) => Response | Promise<Response>;

export interface DecoyGuard {
  inspect(req: RequestInfo): Promise<DecoyHit | null>;
  /** one touch: blocks locally (blockSeconds) and hands it to the reporter; resolves to the reporter's HTTP status, or 0 (no reporter: nothing sent) */
  report(decoyId: string, req: RequestInfo): Promise<number>;
  /** the decoyId of honey record `ref`, or null: a lookup only (no report, no block), used by LiveGuard.honeyRead */
  recordOf(ref: string | number): string | null;
  /** call when your code reads a row; reports (and resolves true) when `ref` is one of your honey records */
  recordRead(ref: string | number, req?: RequestInfo): Promise<boolean>;
  isBlocked(ip: string | undefined): boolean;
  express(): NodeMiddleware;
  worker(handler: WorkerHandler): WorkerHandler;
}

export declare function createDecoyGuard(opts?: DecoyGuardOptions): DecoyGuard;
/** sha256 hex of a string: turn a planted canary value into the hash you configure */
export declare function canarySha256(value: string): Promise<string>;
/** mint one distinct canary per location: `plant` = the values to put in place (shown once; never in config or logs),
 *  `canaries` = the decoy guard config (decoyId, sha256, location; never the value) */
export declare function mintCanaries(locations: CanaryLocation[], opts: { prefix: string; idPrefix?: string; length?: number }): Promise<{
  plant: { decoyId: string; location: CanaryLocation; value: string }[];
  canaries: { decoyId: string; sha256: string; location: CanaryLocation }[];
}>;

/** A console answer the reporter verified (signature, time window, organization). The guard still bounds it. */
export interface ConsoleAnswer { mode?: unknown; disable?: unknown; block?: unknown; blockSeconds?: unknown; slam?: unknown }

/** What the live guard hands events to: createConsoleReporter(...) from @xtarwall/xdefend-console. One per guard. */
export interface LiveReporter {
  /** called once by the guard: the only way to apply a verified console answer */
  attach(sink: { apply(answer: ConsoleAnswer): void; onError(e: unknown): void }): void;
  event(ruleId: string, action: "observed" | "blocked", source: { ip?: string; asn?: number; country?: string; userAgent?: string; method?: string; path: string }): Promise<unknown> | undefined;
  /** called on each request: pulls when one is due */
  tick(): Promise<unknown> | undefined;
  pull(): Promise<unknown> | null;
  drain(): Promise<void>;
  /** optional: the guard hands it each slam action (a slam applied, a request a slam denied) */
  trap?(kind: "rule_slammed" | "slam_blocked", info: { ip?: string; asn?: number; country?: string; userAgent?: string; method?: string; path: string | null; ref: string | null; count: number }): Promise<unknown> | undefined;
}

/** A path or a shipped rule Xtarwall proved for your organisation, as the guard holds it once applied. */
export interface Slam { id: string; path: string | null; method: string; ruleId: string | null; until: number }

/** No reporter = local-only mode (the library has no network code; the optional front door in front/ is a separate server). The console's settings (consoleUrl, orgId,
 *  tripKey and the network function) belong to the reporter; given here, they throw. */
export type LiveGuardOptions = LiveGuardBaseOptions & { reporter?: LiveReporter };

export interface LiveGuardBaseOptions {
  /** local-only: the mode; with a console: the mode before a verified console answer (default "observe") */
  mode?: "observe" | "block";
  /** false = this guard never blocks, whatever the console says (default true) */
  allowBlock?: boolean;
  /** rule ids to leave out */
  disable?: string[];
  /** replace the shipped rule list */
  rules?: Rule[];
  /** a decoy guard (createDecoyGuard) whose touchers are blocked too */
  decoys?: Pick<DecoyGuard, "inspect" | "report"> & Partial<Pick<DecoyGuard, "recordOf">>;
  /** how long a decoy toucher or a pulled source is blocked (default 600, max 86,400) */
  blockSeconds?: number;
  /** block mode: a source past `matches` in `perSeconds` gets 429 for `holdSeconds`; false = off */
  rateLimit?: { matches?: number; perSeconds?: number; holdSeconds?: number } | false;
  /** check the parsed body in Node (default true) */
  inspectBody?: boolean;
  /** check a JSON body up to maxBody in a Worker (default false) */
  workerInspectBody?: boolean;
  /** body characters read (default 16,384, max 65,536) */
  maxBody?: number;
  /** how to read the client IP in Node (default req.ip, else the socket peer) */
  ipOf?: (req: any) => string | undefined;
  /** proxies you run in front of the app; X-Forwarded-For is then read that many entries from the right (default 0 = never) */
  proxyHops?: number;
  /** size of each in-memory source table (default 50,000) */
  maxSources?: number;
  /** strict uploads (default false): refuse, in block mode, a request whose body held a part the guard could not fully
   *  inspect (opaque binary bytes a raw-multipart adapter could not decode, marked info.unscanned). Default off: such a
   *  part passes un-scanned and uploads keep working. The JS core takes an already-parsed body, so a plain Express app
   *  never sets info.unscanned; a raw-multipart adapter (the python/ and go/ ports) is what enforces this. */
  strictUploads?: boolean;
  /** fail closed on an unknown length (default false, 0.1.10 item 21): under a slammed body-reading rule, a request body
   *  with no Content-Length (Transfer-Encoding: chunked, or a non-empty body with neither header, as HTTP/2 sends) is
   *  treated as not read whole (403 body.unscanned): an earlier middleware may have consumed part of it unseen. A
   *  Transfer-Encoding header wins over a Content-Length, and a Content-Length that is not plain ASCII digits is unknown. */
  failClosedUnknownLength?: boolean;
  /** slam: true lets a verified console answer deny a path (or switch on a shipped rule) Xtarwall proved for your
   *  organisation, 403 even in observe mode (default off; never with allowBlock: false; at most 100, each for at most a
   *  day per answer; "/", wildcards and query strings refused). caseSensitivePaths: true if your routes are. */
  trap?: TrapOptions;
  /** contain hooks and tarpit (opt-in, off by default): they act only with contain: true AND your own mode: "block"
   *  (a console answer never arms them) AND allowBlock not false AND the hook supplied in `trap`. The guard only CALLS
   *  your hooks; it never ends a session, rotates a key or switches anything off itself. */
  contain?: boolean;
  /** local-only mode (no reporter): the first rule match this process records (observe) or the first request it
   *  blocks (block mode) logs ONE line through console.info: what happened, and what XShield from xtarwall.com adds.
   *  Once per process (a Worker: once per isolate), never per request; the line holds the rule id and the mode only,
   *  never request data. false = never (default true). A guard with false does not use up the process's one line. */
  hints?: boolean;
  /** a local sink called once for each security-relevant event (a rule match in observe or block, a decoy / canary
   *  hit, a slam block), in local-only mode and with a reporter alike. It gets the same minimal, PII-light fields the
   *  reporter is given (rule id, action, method, path without its query, IP / ASN / country, user agent, a timestamp) —
   *  never a body and never a query string. Fire-and-forget (never in the request path; a Worker's waitUntil keeps it
   *  alive), a throw or a rejection in it reaches onError, never the request. It adds no network code: shipping an
   *  event is the host app's own job (feeds.js has pure OCSF / ECS / SIEM formatters). Default: unset = nothing happens. */
  onEvent?: (event: GuardEvent) => void | Promise<unknown>;
  /** Identity deny-list (opt-in, default off): block an inbound request whose identity token is on the operator's own
   *  local list. The guard does no crypto and never sees a raw identity — identityOf returns the request's token(s) in
   *  the SAME opaque form the deny-list holds (hash both sides with hashIdentity). Absent identityOf or an empty
   *  denyList = off. identityOf gets `info` (its headers is a plain object in Node, a Headers in a Worker), not the raw
   *  req; it may be async. A throw or rejection fails open (onError is told). A match answers 403 in block mode, and is
   *  recorded (never blocked, never rate-limit-counted) in observe mode. The list is snapshotted at create time.
   *
   *  identityOf runs IN THE REQUEST PATH (it is awaited before the ordinary rule checks), so it must be fast and ideally
   *  SYNCHRONOUS: extract the one authoritative credential by name and hash it — do not bulk-hash every cookie or header.
   *  A promise it returns is bounded by identityTimeoutMs (default 50 ms): a hung / never-settling promise does not stall
   *  the request, it is treated as no identity (fail open, onError told). Return the authoritative token first; the
   *  deny-set membership scan is bounded, so a token far down a very long list is not guaranteed to be examined. */
  /** opt-in, default OFF (AVAD 0.2 §4.2): a SYNC function returning this request's identity as an already-keyed hash,
   *  { kind, hash, hash_key_id }, attached to onEvent events as `identity` (for toAvad). The guard does no crypto and
   *  never sees a raw identity; a throw, a promise or a wrong shape = no identity on that event (onError told). It is
   *  unrelated to the identity deny-list (identityOf + denyList), which stays OFF unless both are given. */
  eventIdentity?: (info: RequestInfo) => AvadIdentity | null | undefined;
  identityOf?: (info: RequestInfo) => string | string[] | Record<string, unknown> | null | undefined | Promise<string | string[] | Record<string, unknown> | null | undefined>;
  /** the opaque identity tokens to block, read once at create time (an iterable of non-empty strings, never a bare
   *  string). A non-empty list that yields no valid string token throws at createLiveGuard time (fail loud, not silent). */
  denyList?: Iterable<string>;
  /** the SAME list from createIdentityList() handed to every guard you run (off by default): an identityOf token on it
   *  is refused (block mode) or recorded (observe mode), like denyList. */
  identityList?: IdentityList;
  /** with identityList + quarantineIdentity + your OWN mode "block" (allowBlock not false): the keyed hash of the
   *  request that itself touched a decoy route, presented a canary or read a honey record goes on identityList for
   *  `seconds` (default 3600, capped by the list's maxTtlSeconds). Off by default. A console that switches the mode to
   *  block never switches quarantine on; configured but off = onError told once at create time. */
  quarantine?: boolean | { seconds?: number };
  /** required by quarantine (refused at create time without it), never eventIdentity: a SYNC function returning the
   *  keyed hash { kind, hash, hash_key_id } of a credential your server VERIFIED and the client has to hold (the session
   *  token or API key value), never an id the client can name (a user id header, an unverified JWT sub). Anything else
   *  (null, a promise, a wrong shape) quarantines nothing (onError told). */
  quarantineIdentity?: (info: RequestInfo) => AvadIdentity | null | undefined;
  /** how long (ms) a promise returned by identityOf may take before it is bounded and treated as no identity (fail open,
   *  onError told). Default 50, clamped to [1, 5000]. A synchronous identityOf is never timed. */
  identityTimeoutMs?: number;
  /** RESPONSE TRIPWIRE (opt-in, default OFF). Inspect the OUTGOING response for operator-planted honey-markers (a canary
   *  API key, a secret-file sentinel) and, in block mode, refuse the response in flight (403 Forbidden) so a data dump
   *  carrying a marker never leaves the app; observe mode records it (a new `response_tripwire` event) and sends the body
   *  unchanged. Absent, `false`, or no usable marker = OFF — the response path is not wrapped and nothing is added.
   *  `markers` is a snapshot iterable of opaque strings (NOT a bare string), each 8-512 chars (short markers are a
   *  footgun; a non-empty list with no usable marker throws at create time). The scan is bounded by `maxScan` bytes
   *  (default 65536, clamped [256, 262144]); a marker beyond it, in headers, or in a JSON-escaped body is not seen, and
   *  the response is never buffered past `maxScan`. Fail-OPEN: any wrapper error delivers the original response untouched.
   *  Mount AFTER any compression middleware (it scans the bytes it is given, i.e. plaintext); express() snapshots the
   *  app's own Content-Encoding just before the head or a byte leaves the guard, so an outer compression() setting its
   *  own afterwards never switches the scan off. The body is read as UTF-8 and in its declared charset. NEVER SILENT: a response that cannot be scanned gets a `not_scannable` event EVERY
   *  time; in block mode a flush scans what is held first, and a response that went live early (SSE, a clean flush) keeps
   *  being counted up to `maxScan`, a delivered marker recorded as `observed`; observe mode records at a full window, at
   *  end or on close. In block mode the app sees the request without Range / If-Range / Accept-Charset, without a
   *  charset parameter in Accept (parsed, quoted-string aware; a leftover "charset" becomes `*` + `/*`) and with
   *  Accept-Encoding: identity (express(): `req.headers` only, restored before anything leaves the guard;
   *  `req.rawHeaders` and `req.headersDistinct` keep the client's values).
   *  `onTimeout` (Worker block mode only): the Worker scan is time-bounded (1 s); "open" (default) delivers a response
   *  that did not produce `maxScan` bytes in time UNSCANNED, "closed" refuses it with the same 403 as a hit. Either way
   *  EVERY timeout emits a `response_tripwire` event with `reason: "scan_timeout"`. Any other value throws at create
   *  time. Observe mode never blocks (a timeout is only recorded); express() has no time bound, so it never applies. */
  responseTripwire?: { markers: Iterable<string>; maxScan?: number; onTimeout?: "open" | "closed" } | false;
  now?: () => number;
  onError?: (e: unknown) => void;
}

/** One security event handed to onEvent: the same minimal, PII-light fields the reporter gets, never a body or query. */
/** an identity as an already-KEYED hash (open agent-defence spec AVAD 0.2 §4.2): hash = HMAC-SHA-256 in 64 lower-case
 *  hex, hash_key_id = your name for the secret that made it, kind = what the value was ("user", "session", "api_key") */
export interface AvadIdentity { kind: string; hash: string; hash_key_id: string }

export interface GuardEvent {
  /** decoy_hit only: which kind of decoy was touched (a decoy route, a canary key, a honey record) */
  decoyKind?: "route" | "canary" | "honey";
  /** decoy_hit of a canary configured with a location only: where it was planted (exported by toAvad as decoy.placement) */
  decoyLocation?: CanaryLocation;
  /** present only when the RAW request target carried a path parameter (a raw or encoded ';'): the path cut from the
   *  raw target exactly as the console reporter gets it ('/a;token=x%2FS3CR3T/.env' is '/a/.env'). `path` keeps the
   *  decoded request path; toAvad exports reportPath when it is present. */
  reportPath?: string;
  /** present only when the guard's eventIdentity option returned a well-formed keyed identity for this request
   *  (decoy, rule, slam and identity events; never a response tripwire) */
  identity?: AvadIdentity;
  /** a rule match (observe or block, including body.unscanned), a decoy / canary touch, a slam block, an identity
   *  deny-list hit, a response tripwire (a planted marker in an outgoing response), or a response (an action the guard
   *  took once its hook succeeded: action is then "session_kill" | "key_rotate" | "component_isolate" |
   *  "identity_quarantine"; the feeds rate it High, an alert) */
  type: "rule_match" | "decoy_hit" | "slam_blocked" | "identity_denied" | "response_tripwire" | "response";
  /** "observed" = recorded, the request / response went through; "blocked" = answered 403 (a decoy and a slam are always
   *  blocked; an identity hit and a response tripwire are blocked in block mode, observed in observe mode). "not_scannable"
   *  occurs ONLY for a response tripwire: the outgoing body could not be (fully) scanned — see `reason` — so it was
   *  delivered unchanged (fail-open). Emitted for EVERY such response; the onError warning is once per guard per reason.
   *  It is sent to the local onEvent sink only, never to the console reporter. "late_write_refused" occurs ONLY for a
   *  response tripwire from the Go guard (CheckWrap / Middleware, block mode) or the JVM filter (after an async timeout
   *  or I/O error decided the response, block mode): the app wrote after the guard had finished
   *  the response, and nothing of that write was sent; Informational (the feeds rate it "info"), once per response. */
  action: "observed" | "blocked" | "not_scannable" | "late_write_refused" | "session_kill" | "key_rotate" | "component_isolate" | "identity_quarantine";
  /** a response event's expiry (ms epoch), e.g. when an identity_quarantine lets go */
  expires?: number;
  /** the matched rule id (rule_match, or a slammed rule); null for a decoy hit, a path-only slam, an identity hit or a
   *  response tripwire */
  ruleId: string | null;
  /** the decoy id (decoy_hit), the slam id (slam_blocked), or the count of distinct markers found (response_tripwire, as
   *  a string); null for a rule match, an identity hit, or a not_scannable tripwire (nothing was scanned) */
  ref: string | null;
  method: string;
  /** the path, without its query string */
  path: string;
  ip?: string;
  asn?: number;
  country?: string;
  userAgent?: string;
  /** ms since the epoch, from the guard's own clock (now) */
  timestamp: number;
  /** ONLY on a response_tripwire `not_scannable` (or a refused timeout): "encoding" = content-encoded body; "charset" =
   *  a declared charset this runtime cannot decode (nothing matched in its UTF-8 reading); "partial" = a 206 /
   *  Content-Range body (nothing matched in the part seen); "offload" = the response carries X-Accel-Redirect /
   *  X-Sendfile / X-LiteSpeed-Location / X-Lighttpd-Send-File, so the front server sends a file the guard never saw (the
   *  body the app wrote was still scanned; a marker in it is refused or recorded); "scan_timeout" = a Worker scan hit its time bound (action
   *  "not_scannable" = delivered with only the buffered part checked, "blocked" = refused because onTimeout is "closed";
   *  ref is null — only the first bytesScanned bytes were checked; a marker in them is a normal hit, not a timeout) */
  reason?: "encoding" | "charset" | "partial" | "offload" | "scan_timeout";
  /** scan_timeout only: bytes read before the time bound */
  bytesScanned?: number;
  /** scan_timeout only: the maxScan byte limit the scan was reading towards */
  limit?: number;
  /** scan_timeout only: the time bound in ms */
  timeoutMs?: number;
}

export interface Decision {
  respond: null | { status: number; text: string; headers?: Record<string, string> };
  tasks: Promise<unknown>[];
  rule: string | null;
  /** contain on with trap.tarpit: await guard.tarpit(signal) before answering (express() and worker() do it for you) */
  tarpit?: true;
}

/** who made the request, as your identify(req) reads it (whole strings; over 4,096 UTF-8 bytes = refused; null when unknown) */
export interface ContainIdentity { readonly userId: string | null; readonly sessionId: string | null }
/** what triggered a contain hook: frozen, null-prototype, nothing from headers or body, never the canary value */
export interface ContainContext {
  readonly reason: "decoy_route" | "canary_key" | "honey_record";
  readonly decoyId: string;
  readonly source: string | null;
  readonly method: string | null;
  /** the request path, no query string */
  readonly path: string;
  /** the guard's clock (ms) */
  readonly at: number;
}

export interface TrapOptions {
  /** slam: true lets a verified console answer deny a path (or switch on a shipped rule) Xtarwall proved for your
   *  organisation, 403 even in observe mode (default off; never with allowBlock: false; at most 100, each for at most a
   *  day per answer; "/", wildcards and query strings refused). */
  slam?: boolean;
  /** caseSensitivePaths: true if your routes are (slam path matching) */
  caseSensitivePaths?: boolean;
  /** contain: your request object (Express req, Worker Request, or the info you passed to decide) -> who it is.
   *  Return a SERVER-VERIFIED identity only (a session your app checked, a JWT whose signature you verified), never a
   *  raw header or an unverified token; return the session id so evict ends that one session. Synchronous only: a
   *  promise = no identity (onError told once). Read on the hit request only; a throw = no identity (onError is told). */
  identify?: (req: any) => { userId?: string | number | null; sessionId?: string | number | null } | null | undefined;
  /** contain: end this identity's session. Called once per identity per dedupeSeconds; never awaited on the request path.
   *  On a decoy ROUTE hit or a honey read only for a same-origin script request (Sec-Fetch-Site same-origin, mode cors /
   *  same-origin, dest empty; else an Origin whose host is the Host header): a cross-site link, image, prefetch or form
   *  never evicts. */
  onEvict?: (identity: ContainIdentity, ctx: ContainContext) => unknown;
  /** contain: rotate your real key `keyRef` (mapped in `keys` from the canary decoyId that was presented); at most once
   *  per key reference per process */
  onRotate?: (keyRef: string, ctx: ContainContext) => unknown;
  /** contain: switch off / fence `component` (mapped in `components` from the decoyId that was touched). A route hit or
   *  a honey read isolates only on a same-origin script request carrying an identity from identify(); a canary always. */
  onIsolate?: (component: string, ctx: ContainContext) => unknown;
  /** canary decoyId -> your own key reference (the canary value is never passed to a hook); at most 1,000 */
  keys?: Record<string, string>;
  /** decoyId -> your component name; at most 1,000 */
  components?: Record<string, string>;
  /** route decoyIds whose hit may call onIsolate (opt-in per decoy), and only on a same-origin script request with a
   *  verified identity (needs identify). Warning: any signed-in user calling a listed route from your pages switches
   *  the component off until you switch it back on. */
  isolateOnRoute?: string[];
  /** a hook promise not settled after this many ms is counted failed (default 30,000, 10-300,000); a promise cannot be
   *  cancelled (it keeps running and keeps its running slot until it settles, 600 s at most), so give your hook its own
   *  timeout too. At most 256 calls of each hook hold a running slot at once; a call still running after 600 s frees its
   *  slot (onError told), so stalled hooks never stop new containments for good; at most 1,024 calls of each hook are
   *  pending at once, stalled ones included (past that a hook is not started, onError told; the block still applies). A call still running holds its key (key
   *  reference, identity or component) for at most 600 s: no second call for that key meanwhile; then the next hit starts
   *  it again (onError told, contain().hooks.rearmed counted). */
  hookTimeoutMs?: number;
  /** each hook at most this many calls a minute (default 30, 1-1,000) */
  maxPerMinute?: number;
  /** one (hook, key) at most once in this many seconds (default 300, 10-86,400); evict is keyed by the identity */
  dedupeSeconds?: number;
  /** delay a decoy route's 404 and an already-blocked source's 403 by one bounded wait: delayMs default 5,000 (max
   *  30,000), maxConcurrent default 32 (max 1,024), at most one waiting request per source (an IPv6 source by its
   *  /64); no free slot = no delay; a client that hangs up frees its slot */
  tarpit?: boolean | { delayMs?: number; maxConcurrent?: number };
}

export interface LiveGuard {
  /** true in local-only mode (no reporter): nothing leaves the process */
  readonly local: boolean;
  /** whether strict uploads is on (opt-in, default off) */
  readonly strictUploads: boolean;
  /** decide one request; never throws */
  decide(info: RequestInfo, bodyOpts?: { inspectBody?: boolean; maxBody?: number }): Promise<Decision>;
  /** Express / Connect / node:http middleware */
  express(): NodeMiddleware;
  /** Cloudflare Worker: export default { fetch: guard.worker(yourHandler) } */
  worker(handler: WorkerHandler): WorkerHandler;
  mode(): "observe" | "block";
  isBlocked(ip: string | undefined): boolean;
  isHeld(ip: string | undefined): boolean;
  /** the rules switched off by the last verified console pull */
  consoleDisabled(): string[];
  /** the rising rules (W13U-x5) of the last verified console answer carrying them: tag a match of a listed rule; "block" also blocks (never with allowBlock: false) */
  rising(): { id: string; match: string[]; action: "observe" | "block" }[];
  pull(): Promise<unknown> | null;
  /** wait for every report still queued or in flight (tests; a graceful shutdown) */
  drain(): Promise<void>;
  sources(): { blocked: number; held: number; counting: number; networks: number; heapNodes: number; overflowTokens: number };
  /** whether slams are switched on, and the slams in force now */
  trap(): { slam: boolean; slams: Slam[] };
  /** your code read a row: when `ref` is a honey record of the decoy guard, the reader's source is blocked, reported
   *  (with a reporter) and, when contain is on, the contain hooks run. null = not a honey record. In a Worker, pass
   *  the tasks to ctx.waitUntil. Never throws. The source IP: opts.ip (one you trust) wins, then your ipOf(req); a
   *  Fetch Request's cf-connecting-ip is read only on a guard whose worker() was called (off Cloudflare anyone can
   *  send that header); otherwise the Node rules (req.ip / proxyHops / socket peer). */
  honeyRead(ref: string | number, req: any, opts?: { ip?: string }): { decoyId: string; tasks: Promise<unknown>[] } | null;
  /** one bounded tarpit delay (a Decision with tarpit: true); source = the client address (one wait per source, an
   *  IPv6 address by its /64). Resolves false at once when off, no slot is free or that source already waits. */
  tarpit(signal?: AbortSignal, source?: string): Promise<boolean>;
  /** whether contain is on, the tarpit's counters and the hooks' counters */
  contain(): { on: boolean; tarpit: null | { active: number; applied: number; skipped: number; peak: number; delayMs: number; maxConcurrent: number }; hooks: null | { called: number; deduped: number; dropped: number; failed: number; rearmed: number; alive: { evict: number; rotate: number; isolate: number }; saturated: boolean } };
  /** the ids of the rules this guard checks */
  rules: string[];
}

export declare function createLiveGuard(opts?: LiveGuardOptions): LiveGuard;
/** the key a source is blocked and counted by: IPv4 as is, IPv4-mapped IPv6 as its IPv4, other IPv6 as its /64 */
export declare function sourceKey(ip: string): string | undefined;

/** HMAC-SHA-256(secret, value) as a lower-case hex string — the opaque token the guard's denyList / identityOf compare.
 *  Hash both sides with the same secret (node:crypto's createHmac gives the same token synchronously in Node). Uses the
 *  global Web Crypto (Node 20+ and Workers); secret and value must both be non-empty strings. */
export declare function hashIdentity(secret: string, value: string): Promise<string>;
/** an AVAD 0.2 identity block: { kind, hash: hashIdentity(secret, value), hash_key_id: keyId }. keyId is YOUR name for
 *  the secret (rotate the secret, change the key id); never derive it from the secret. */
export declare function avadIdentity(kind: string, value: string, secret: string, keyId: string): Promise<AvadIdentity>;

// ---- AVAD: the open agent-defence spec's event (avad/0.2), level 1 -------------------------------------------------

/** the wire identifier every AVAD event carries: "avad/0.2" */
export declare const AVAD_SPEC: "avad/0.2";
/** the code-point caps applied to copied strings (path 512, user_agent 256, method 16, ip 64, country 8, other 128) */
export declare const AVAD_CAPS: Readonly<{ path: number; user_agent: number; method: number; ip: number; country: number; label: number }>;
/** make one copied string inert (AVAD §4.1): control, line-break and text-direction characters removed, capped by code points */
export declare function avadInert(s: unknown, cap: number): string;
/** one AVAD 0.2 event (JSON-ready) */
export interface AvadEvent {
  spec: "avad/0.2"; id: string; time: string; signal: string; class: "near_certain" | "context" | "response";
  identity?: AvadIdentity; decoy?: { kind: string; id: string; placement?: CanaryLocation };
  http: { method?: string; path: string };
  source?: { ip?: string; asn?: number; country?: string; user_agent?: string };
}
/** pure mapper: one GuardEvent -> one AVAD 0.2 event. opts.id pins the event id (a UUID; else a random one);
 *  opts.identity wins over event.identity. Only a keyed hash (64 lower-case hex) with a kind and key id is carried. */
export declare function toAvad(event: GuardEvent, opts?: { id?: string; identity?: AvadIdentity }): AvadEvent;

// ---- Feeds: pure formatters (no network code) that map one GuardEvent into a SIEM / SOAR / IdP shape ----------------

/** Options every formatter takes: the product it stamps on its output, and (OCSF) an optional repo / app id. */
export interface FeedOptions {
  /** override the product name, vendor and url (default XDefend / Xtarwall) */
  product?: { name?: string; vendor?: string; url?: string; version?: string };
  /** the product version to stamp; omitted from the output when absent (nothing is hard-coded) */
  productVersion?: string;
  /** OCSF only: an id for the app / repo the event came from, used in resource ids */
  repoId?: string;
}

/** the severity level a formatter gives an event: "high" for a decoy or slam hit, "medium" for a block, "low" for an
 *  observed match (never "proven"; XDefend does not claim a match is real); "info" for a response tripwire that is a
 *  warning, not a detection (not_scannable, late_write_refused, a delivered scan timeout). */
export declare function feedSeverity(event: GuardEvent): "info" | "low" | "medium" | "high";
/** a short, body-free sentence describing the event (the OCSF / ECS message and the SIEM row's Message) */
export declare function describeFeedEvent(event: GuardEvent): string;
/** map one GuardEvent to an OCSF 1.10.0 Detection Finding (class_uid 2004), matched to @xtarwall/xwatch's envelope */
export declare function toOcsf(event: GuardEvent, opts?: FeedOptions): Record<string, unknown>;
/** map one GuardEvent to an Elastic Common Schema (ECS) document (observer=waf) */
export declare function toEcs(event: GuardEvent, opts?: FeedOptions): Record<string, unknown>;
/** map one GuardEvent to a flat Sentinel-style SIEM / webhook row (reusing XWatch's column names) */
export declare function toSiemEvent(event: GuardEvent, opts?: FeedOptions): Record<string, string | number>;
/** the columns a toSiemEvent row carries, in a stable order */
export declare const SIEM_COLUMNS: readonly string[];

/** One opaque-token identity list shared by every guard you run (identity-list.js). */
export interface IdentityList {
  readonly format: string;
  add(token: string, ttlSeconds?: number): boolean;
  has(token: string): boolean;
  /** this list's origin id: its snapshots carry it and load() takes only its own (give a stable originId, unique per
   *  worker, to restore after a restart) */
  readonly origin: string;
  /** when the token comes off the list (ms epoch), or null when it is not on it */
  expiresAt(token: string): number | null;
  /** one-step release; keeps a tombstone for maxTtlSeconds so no copy made before the release brings it back */
  remove(token: string): boolean;
  readonly size: number;
  /** a LOCAL restart cache of this list (its catches, releases and the last console order with its issuedAt); each
   *  call is numbered above any generation this list made or loaded */
  snapshot(): IdentityListSnapshot;
  /** restore this list's OWN snapshot by merging (nothing held is erased). Throws (nothing changed) on a bad format,
   *  another origin, or a generation not above one this list made or loaded. The only cross-guard path is
   *  applySignedOrder. */
  load(snapshot: IdentityListSnapshot): number;
  /** your console's signed full list; sequenced per org by issuedAt (an equal or older one is a replay and dropped).
   *  load() your restart cache BEFORE accepting orders: a list that has applied none accepts any valid order in the
   *  300 s window once. */
  applySignedOrder(rawBody: string, header: string): Promise<{ ok: true; applied: number } | { ok: false; reason: string }>;
}
export interface IdentityListSnapshot {
  format: string;
  origin: string;
  generation: number;
  entries: { token: string; expires: number; at: number }[];
  removed?: { token: string; at: number; until: number }[];
  /** issuedAt (unix s) of the last console order applied, or null */
  orderAt?: number | null;
  orders?: { token: string; expires: number }[];
}
export declare function createIdentityList(opts?: { maxEntries?: number; maxTtlSeconds?: number; defaultTtlSeconds?: number; orgId?: string; orderKey?: string; originId?: string; now?: () => number }): IdentityList;
export declare function isIdentityToken(t: unknown): boolean;
export declare const IDENTITY_LIST_FORMAT: string;
export declare const IDENTITY_LIST_LIMITS: { readonly [k: string]: unknown };
export declare const AVAD_RESPONSES: readonly string[];
