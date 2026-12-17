// Ship XDefend events to a SOAR platform (Tines, Torq, Splunk SOAR, a Cortex XSOAR playbook, an n8n / Zapier webhook)
// as OCSF findings, using YOUR app's fetch. The SOAR webhook triggers a playbook: enrich the IP, open a case, page
// on-call. The guard has no network code; this runs in your app.
//
//   import { createLiveGuard } from "@xtarwall/xdefend";
//   import { attachSoar } from "./ship-to-soar.mjs";
//   const guard = createLiveGuard({ mode: "block", onEvent: attachSoar() });
import { toOcsf } from "@xtarwall/xdefend";
import { createBatcher } from "./batcher.mjs";

export function attachSoar() {
  const url = process.env.SOAR_WEBHOOK_URL;      // the playbook's inbound webhook
  const secret = process.env.SOAR_WEBHOOK_SECRET;
  const batcher = createBatcher({
    maxBatch: 50,
    async send(events) {
      // Most SOAR inbound webhooks take a JSON array of findings per call.
      const findings = events.map((ev) => toOcsf(ev, { repoId: process.env.APP_NAME }));
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json", "x-webhook-secret": secret }, body: JSON.stringify({ source: "xdefend", findings }) });
      if (!res.ok) throw new Error(`SOAR webhook ${res.status}`);
    },
  });
  attachSoar._batcher = batcher;
  return (event) => batcher.push(event);
}
