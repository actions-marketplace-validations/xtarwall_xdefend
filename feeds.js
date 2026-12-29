// @xtarwall/xdefend feeds: PURE formatters that map one minimal guard event (the object the guard hands your
// `onEvent` callback) into the shapes a SIEM / SOAR / identity provider reads — OCSF, ECS (Elastic Common Schema)
// and a flat Sentinel-style row. No dependencies, NO network code, no I/O: these functions only shape an object.
// Shipping the result anywhere is your app's own job, done with your app's own network client, OUTSIDE the guard
// (see examples/feeds). The guard package stays "no dependencies, no network code".
//
// The event every formatter takes (exactly the PII-light fields the guard already hands `onEvent`, never a body and
// never a query string):
//   { type: "rule_match" | "decoy_hit" | "slam_blocked" | "identity_denied" | "response_tripwire" | "response",
//                              // response: an action the guard took (action = session_kill | key_rotate |
//                              //   component_isolate | identity_quarantine), with expires? (ms) and identity? { kind,
//                              //   hash, hash_key_id }; High, an alert
//     action: "observed" | "blocked" | "not_scannable" | "late_write_refused",
//                              // not_scannable: ONLY a response_tripwire whose outgoing body could not be (fully)
//                              //   scanned (see reason); delivered unscanned, a warning
//                              // late_write_refused: ONLY a response_tripwire (the Go guard's CheckWrap / Middleware, or
//                              //   the JVM filter after an async timeout / I/O error, block mode): the app wrote after
//                              //   the guard had finished the response; nothing of it
//                              //   was sent, Informational
//     ruleId: string | null,   // the matched rule id (rule_match / a slammed rule); null otherwise
//     ref: string | null,      // the decoy id (decoy_hit), slam id (slam_blocked) or marker count (response_tripwire); null for a not_scannable tripwire
//     reason?: "encoding" | "charset" | "partial" | "offload" | "upgrade" | "unscanned" | "async" | "file" | "stream" | "buffer" | "scan_timeout",   // ONLY a not_scannable tripwire (or a refused timeout)
//     bytesScanned?: number, limit?: number, timeoutMs?: number,   // ONLY a Worker tripwire scan that hit its time bound
//                              //   (action not_scannable = delivered, blocked = onTimeout "closed")
//     method: string, path: string,              // path has no query string
//     ip?: string, asn?: number, country?: string, userAgent?: string,
//     timestamp: number }      // ms since the epoch, from the guard's own clock
//
// Field names and the envelope are matched to what @xtarwall/xwatch already ships (its OCSF Detection Finding and its
// Sentinel row), so XDefend live events and XWatch findings speak the same schema. XDefend never calls a finding
// "proven": an observed rule match is Informational/Low, a block is Medium, a decoy or slam hit (a route your pages
// never link to, or a path Xtarwall proved for your org) is High.

/** the product every formatter stamps on its output; override any field through opts.product (and opts.productVersion). */
const PRODUCT = Object.freeze({ name: "XDefend", vendor: "Xtarwall", url: "https://github.com/xtarwall/xdefend" });

/** severity level for an event: a block is weightier than an observe; a decoy touch or a proved-path slam is highest.
 *  Never above Low/Informational for an un-acted (observe) rule match — XDefend does not claim a match is real. */
export function feedSeverity(ev) {
  // a response is an action the guard took after a near-certain trigger (its hook succeeded): High, an alert
  if (ev.type === "response") return "high";
  if (ev.type === "decoy_hit" || ev.type === "slam_blocked") return "high";
  // a response tripwire fired on an outgoing data dump carrying a planted marker: a refused leak is highest, a recorded
  // one (observe) weightier than an ordinary observe match. A not_scannable tripwire found NO marker (the body could not
  // be scanned) — it is a configuration warning, not a detection, so it is Informational.
  // A scan TIMEOUT means only the first bytesScanned bytes were checked (a marker in them is reported as a normal hit,
  // never as a timeout; the rest was NOT scanned): delivered = Informational, refused (onTimeout "closed") = Low (an
  // availability event the operator chose, never a detected leak).
  if (ev.type === "response_tripwire" && ev.reason === "scan_timeout") return ev.action === "blocked" ? "low" : "info";
  // late_write_refused: a write after the response was finished was dropped (nothing left, no marker found): Informational
  if (ev.type === "response_tripwire") return ev.action === "not_scannable" || ev.action === "late_write_refused" ? "info" : ev.action === "blocked" ? "high" : "medium";
  if (ev.action === "blocked") return "medium";
  return "low";
}

const OCSF_SEV_ID = Object.freeze({ info: 1, low: 2, medium: 3, high: 4, critical: 5 });
const OCSF_SEV_NAME = Object.freeze({ info: "Informational", low: "Low", medium: "Medium", high: "High", critical: "Critical" });
// XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
const SENTINEL_SEV = Object.freeze({ critical: "High", high: "High", medium: "Medium", low: "Low", info: "Informational" });

// response events (type "response"): the action the guard took, its expiry and the keyed identity hash it acted on
const RESPONSE_TEXT = Object.freeze({ session_kill: "ended the session", key_rotate: "rotated the exposed key", component_isolate: "isolated the component", identity_quarantine: "quarantined the identity" });
const responseAction = (ev) => (typeof ev.action === "string" ? ev.action.replace(/[^A-Za-z0-9_.:-]/g, "").slice(0, 64) : "") || "?";
// an expiry is a time in years 1970-9999 (0 .. 253402300799999 ms): the plain ISO form every port writes the same
const responseExpires = (ev) => (typeof ev.expires === "number" && Number.isFinite(ev.expires) && ev.expires >= 0 && ev.expires <= 253402300799999 ? ev.expires : null);
function responseIdentity(ev) {
  const i = ev.identity;
  if (!i || typeof i !== "object" || typeof i.hash !== "string" || !/^[0-9a-f]{64}$/.test(i.hash)) return null;
  return { ...(typeof i.kind === "string" ? { kind: i.kind } : {}), hash: i.hash, ...(typeof i.hash_key_id === "string" ? { hash_key_id: i.hash_key_id } : {}) };
}
const isAlertEvent = (ev) => ev.action === "blocked" || ev.type === "response";

/** a short, body-free sentence describing the event (used as the OCSF/ECS message and the Sentinel row's Message). */
export function describeFeedEvent(ev) {
  const where = `${ev.method || "?"} ${ev.path || "/"}`;
  if (ev.type === "response") {
    const act = responseAction(ev), x = responseExpires(ev);
    const text = Object.prototype.hasOwnProperty.call(RESPONSE_TEXT, act) ? `: ${RESPONSE_TEXT[act]}` : "";
    return `Took response action ${act}${text}${x !== null ? ` until ${new Date(x).toISOString()}` : ""} (${where}).`;
  }
  if (ev.type === "decoy_hit") return `Blocked a request that touched decoy ${ev.ref ?? "?"} (${where}).`;
  if (ev.type === "slam_blocked") return `Blocked a request to a path Xtarwall proved for your organisation${ev.ruleId ? ` (rule ${ev.ruleId})` : ""} (${where}).`;
  if (ev.type === "response_tripwire") {
    if (ev.reason === "scan_timeout") return `${ev.action === "blocked" ? "Refused" : "Delivered"} an outgoing response whose tripwire scan timed out${ev.action === "blocked" ? " (onTimeout: closed)" : ""}: only the first ${Number(ev.bytesScanned) || 0} of ${Number(ev.limit) || 0} bytes were checked, the rest was not scanned (${where}).`;
    if (ev.action === "late_write_refused") return `Refused a write the app made after the guard had finished the response (CheckWrap's done ran first, or the handler had returned); nothing of it was sent \u2014 call done only after the handler has finished writing (${where}).`;
    if (ev.action === "not_scannable") {
      if (ev.reason === "charset") return `Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (${where}).`;
      if (ev.reason === "partial") return `Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (${where}).`;
      if (ev.reason === "offload") return `Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (${where}).`;
      if (ev.reason === "upgrade") return `Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (${where}).`;
      if (ev.reason === "encoding") return `Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (${where}).`;
      if (ev.reason === "unscanned") return `Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (${where}).`;
      if (ev.reason === "async") return `Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (${where}).`;
      if (ev.reason === "file") return `Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (${where}).`;
      if (ev.reason === "stream") return `Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (${where}).`;
      if (ev.reason === "buffer") return `Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (${where}).`;
      return `Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned — check the guard's mounting (${where}).`;
    }
    return `${ev.action === "blocked" ? "Refused an outgoing response carrying" : "Recorded an outgoing response carrying"} ${ev.ref ?? "?"} planted marker(s) (${where}).`;
  }
  const verb = ev.action === "blocked" ? "Blocked a request matching" : "Recorded a match for";
  return `${verb} rule ${ev.ruleId ?? "?"} (${where}, ${ev.action === "blocked" ? "block" : "observe"} mode).`;
}

const ms = (ev) => (Number.isFinite(ev && ev.timestamp) ? ev.timestamp : Date.now());
const product = (opts) => {
  const p = (opts && opts.product) || {};
  return { name: p.name ?? PRODUCT.name, vendor: p.vendor ?? PRODUCT.vendor, url: p.url ?? PRODUCT.url, version: (opts && opts.productVersion) ?? p.version };
};
/** a stable id for one event (OCSF finding_info.uid). No crypto (the package forbids it): the kind, the rule/decoy/slam
 *  reference, the source and the time are enough to tell two events apart and to de-duplicate a re-sent one. */
function eventUid(ev) {
  return `${ev.type}:${ev.ruleId ?? ev.ref ?? "-"}:${ev.ip ?? "-"}:${ms(ev)}`;
}

/**
 * OCSF Detection Finding (class_uid 2004, category 2 "Findings", activity 1 "Create"), schema 1.10.0, matched to the
 * envelope @xtarwall/xwatch writes (metadata.product, finding_info, severity_id/severity, status, is_alert, message).
 * The request's source and path ride along as a standard OCSF src_endpoint / http_request and in `unmapped`.
 * @param {object} ev one guard event  @param {{ product?: object, productVersion?: string, repoId?: string }} [opts]
 */
export function toOcsf(ev, opts = {}) {
  const sev = feedSeverity(ev);
  const pr = product(opts);
  const t = ms(ev);
  const isAlert = isAlertEvent(ev);
  const uid = eventUid(ev);
  const out = {
    activity_id: 1,
    activity_name: "Create",
    category_uid: 2,
    category_name: "Findings",
    class_uid: 2004,
    class_name: "Detection Finding",
    type_uid: 200401,
    type_name: "Detection Finding: Create",
    time: t,
    severity_id: OCSF_SEV_ID[sev],
    severity: OCSF_SEV_NAME[sev],
    status_id: 1,
    status: "New",
    is_alert: isAlert,
    message: describeFeedEvent(ev),
    metadata: {
      version: "1.10.0",
      product: { name: pr.name, vendor_name: pr.vendor, url_string: pr.url, ...(pr.version ? { version: pr.version } : {}) },
      uid,
      labels: [ev.type, ev.action],
    },
    finding_info: {
      uid,
      title: describeFeedEvent(ev),
      desc: describeFeedEvent(ev),
      types: [ev.type, ev.ruleId].filter(Boolean),
      analytic: { name: ev.ruleId ?? ev.ref ?? ev.type, type_id: 1, type: "Rule", uid: `${ev.type}/${ev.ruleId ?? ev.ref ?? "-"}` },
    },
    // the source and the request ride as a standard OCSF Evidence Artifact (Detection Finding 2004 has no top-level
    // src_endpoint / http_request, and the class is additionalProperties:false, so they belong here). `url` is always
    // present so the evidence satisfies the Evidence Artifact anyOf even for an ip-less event (a request with no
    // cf-connecting-ip / undefined ipOf): http_request alone is a valid property but NOT one of the anyOf branches,
    // whereas url and src_endpoint are, so url keeps ip-less OCSF schema-valid for a strict SIEM.
    evidences: [{
      url: { path: ev.path },
      ...(ev.ip || Number.isFinite(ev.asn) || ev.country ? {
        src_endpoint: {
          ...(ev.ip ? { ip: ev.ip } : {}),
          ...(Number.isFinite(ev.asn) ? { autonomous_system: { number: ev.asn } } : {}),
          ...(ev.country ? { location: { country: ev.country } } : {}),
        },
      } : {}),
      http_request: { http_method: ev.method, url: { path: ev.path }, ...(ev.userAgent ? { user_agent: ev.userAgent } : {}) },
    }],
    resources: [{ name: ev.path || "app", uid: `${opts.repoId ?? pr.name}:${ev.path || "app"}`, type: "application" }],
    unmapped: {
      type: ev.type,
      action: ev.action,
      ...(ev.ref ? { ref: ev.ref } : {}),
      ...(opts.repoId ? { repo: opts.repoId } : {}),
      ...(ev.type === "response" && responseExpires(ev) !== null ? { expires: responseExpires(ev) } : {}),
      ...(ev.type === "response" && responseIdentity(ev) ? { identity: responseIdentity(ev) } : {}),
    },
  };
  return out;
}

/**
 * Elastic Common Schema (ECS) document: an observer=waf alert/event with source, http, url and user_agent fields any
 * Elastic / OpenSearch SIEM reads. A block is event.kind "alert", outcome "success", type "denied"; an observe is
 * event.kind "event", outcome "unknown", type "allowed".
 * @param {object} ev one guard event  @param {{ product?: object, productVersion?: string }} [opts]
 */
export function toEcs(ev, opts = {}) {
  const sev = feedSeverity(ev);
  const pr = product(opts);
  const isAlert = isAlertEvent(ev);
  return {
    "@timestamp": new Date(ms(ev)).toISOString(),
    message: describeFeedEvent(ev),
    event: {
      kind: isAlert ? "alert" : "event",
      category: ["intrusion_detection"],
      type: [isAlert ? "denied" : "allowed"],
      action: ev.type,
      outcome: isAlert ? "success" : "unknown",
      provider: "xdefend",
      module: "xdefend",
      dataset: "xdefend.guard",
      severity: OCSF_SEV_ID[sev],
    },
    ...(ev.ruleId || ev.ref ? { rule: { ...(ev.ruleId ? { id: ev.ruleId, name: ev.ruleId } : {}), ...(ev.ref ? { uuid: ev.ref } : {}), ruleset: "xdefend" } } : {}),
    source: {
      ...(ev.ip ? { ip: ev.ip } : {}),
      ...(Number.isFinite(ev.asn) ? { as: { number: ev.asn } } : {}),
      ...(ev.country ? { geo: { country_iso_code: ev.country } } : {}),
    },
    http: { request: { method: ev.method } },
    url: { path: ev.path },
    ...(ev.userAgent ? { user_agent: { original: ev.userAgent } } : {}),
    observer: { vendor: pr.vendor, product: pr.name, type: "waf", ...(pr.version ? { version: pr.version } : {}) },
    tags: [ev.type, ev.action],
    // a response's expiry and the keyed identity hash it acted on, in XDefend's own ECS field set
    ...(ev.type === "response" ? { xdefend: { response: {
      action: responseAction(ev),
      ...(responseExpires(ev) !== null ? { expires: new Date(responseExpires(ev)).toISOString() } : {}),
      ...(responseIdentity(ev) ? { identity: responseIdentity(ev) } : {}),
    } } } : {}),
  };
}

/** The columns a Sentinel-style flat row carries, reusing @xtarwall/xwatch's column names where they overlap
 *  (TimeGenerated, Tool, ToolVersion, RuleId, Severity, Method). Stable order; add, never rename. */
export const SIEM_COLUMNS = Object.freeze([
  "TimeGenerated", "Tool", "ToolVersion", "Type", "Action", "RuleId", "Ref",
  "Severity", "Method", "Path", "SourceIp", "Asn", "Country", "UserAgent", "Message",
]);

/**
 * A flat, generic SIEM / webhook row (one JSON object), good for Microsoft Sentinel's Logs Ingestion API, Splunk HEC's
 * `event` field, a SOAR webhook or any log pipeline. Reuses XWatch's Sentinel column names.
 * @param {object} ev one guard event  @param {{ product?: object, productVersion?: string }} [opts]
 */
export function toSiemEvent(ev, opts = {}) {
  const pr = product(opts);
  return {
    TimeGenerated: new Date(ms(ev)).toISOString(),
    Tool: pr.name,
    ToolVersion: pr.version ?? "",
    Type: ev.type,
    Action: ev.action,
    RuleId: ev.ruleId ?? "",
    Ref: ev.ref ?? "",
    Severity: SENTINEL_SEV[feedSeverity(ev)],
    Method: ev.method ?? "",
    Path: ev.path ?? "",
    SourceIp: ev.ip ?? "",
    Asn: Number.isFinite(ev.asn) ? ev.asn : "",
    Country: ev.country ?? "",
    UserAgent: ev.userAgent ?? "",
    Message: describeFeedEvent(ev),
  };
}
