// Ship XDefend live events to a SIEM, as OCSF or ECS, using YOUR app's own fetch (the guard has no network code).
//
//   import { createLiveGuard } from "@xtarwall/xdefend";
//   import { attachSiem } from "./ship-to-siem.mjs";
//   const guard = createLiveGuard({ mode: "block", onEvent: attachSiem() });
//   app.use(guard.express());
//
// Pick ONE destination below (generic webhook / Splunk HEC / Microsoft Sentinel) and delete the rest. Secrets come from
// the environment — never hard-code them.
import { toOcsf, toEcs, toSiemEvent } from "@xtarwall/xdefend";
import { createBatcher } from "./batcher.mjs";

const PRODUCT_VERSION = process.env.APP_VERSION;   // stamped on each record; omit if you don't track one

// ── 1. A generic SIEM / log webhook that accepts newline-delimited JSON (NDJSON) ────────────────────────────────────
function genericWebhook() {
  const url = process.env.SIEM_URL;              // e.g. https://siem.example.com/ingest
  const token = process.env.SIEM_TOKEN;
  return createBatcher({
    async send(events) {
      const body = events.map((ev) => JSON.stringify(toEcs(ev, { productVersion: PRODUCT_VERSION }))).join("\n");
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/x-ndjson", authorization: `Bearer ${token}` }, body });
      if (!res.ok) throw new Error(`SIEM ingest ${res.status}`);
    },
  });
}

// ── 2. Splunk HTTP Event Collector (HEC) ────────────────────────────────────────────────────────────────────────────
function splunkHec() {
  const url = process.env.SPLUNK_HEC_URL;        // e.g. https://splunk.example.com:8088/services/collector/event
  const token = process.env.SPLUNK_HEC_TOKEN;
  return createBatcher({
    async send(events) {
      // HEC takes one JSON envelope per event, concatenated (no array). `event` is the OCSF finding.
      const body = events.map((ev) => JSON.stringify({ sourcetype: "xdefend:ocsf", event: toOcsf(ev, { productVersion: PRODUCT_VERSION }) })).join("");
      const res = await fetch(url, { method: "POST", headers: { authorization: `Splunk ${token}` }, body });
      if (!res.ok) throw new Error(`Splunk HEC ${res.status}`);
    },
  });
}

// ── 3. Microsoft Sentinel — Logs Ingestion API (via a Data Collection Endpoint + Rule) ──────────────────────────────
// Send a JSON ARRAY of flat rows (toSiemEvent) to the DCR stream. Auth is a bearer token your app already holds for the
// endpoint (acquired out of band with your own identity library — not shown, not the guard's concern).
function sentinel() {
  const endpoint = process.env.SENTINEL_DCE;     // https://<dce>.ingest.monitor.azure.com
  const rule = process.env.SENTINEL_DCR_ID;      // dcr-xxxxxxxx
  const stream = process.env.SENTINEL_STREAM;    // Custom-XDefend_CL
  const getToken = async () => process.env.SENTINEL_TOKEN;   // replace with your token acquisition
  return createBatcher({
    async send(events) {
      const rows = events.map((ev) => toSiemEvent(ev, { productVersion: PRODUCT_VERSION }));
      const url = `${endpoint}/dataCollectionRules/${rule}/streams/${stream}?api-version=2023-01-01`;
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${await getToken()}` }, body: JSON.stringify(rows) });
      if (!res.ok) throw new Error(`Sentinel ingest ${res.status}`);
    },
  });
}

/** Wire one destination and return a function to pass as createLiveGuard({ onEvent }). */
export function attachSiem() {
  const batcher = genericWebhook();              // or splunkHec() / sentinel()
  // keep a reference so a graceful shutdown can flush: await batcher.flush()
  attachSiem._batcher = batcher;
  return (event) => batcher.push(event);         // cheap, never blocks the request
}

// Mark the other recipes as used so a copy of this file passes `node --check` / a linter.
void splunkHec; void sentinel;
