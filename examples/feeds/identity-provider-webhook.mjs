// Tell your identity provider when XDefend sees a stolen credential in use.
//
// A decoy / canary hit (type "decoy_hit") means someone presented one of YOUR planted credentials or touched a route
// your real pages never link to — a strong signal of a compromised or probing actor. On that signal, ask your identity
// provider (Okta / Auth0 / Microsoft Entra) to step up authentication, start a session review, or suspend the source.
// A slam block (type "slam_blocked") on an auth path is worth the same treatment.
//
// This uses YOUR app's fetch and YOUR identity provider's admin API — the guard has no network code and never calls an
// IdP itself. The guard gives you the source IP / ASN / country and the user agent (no account id: XDefend never sees
// who the user is), so your handler maps IP → session/user with your own logs before it acts.
//
//   import { createLiveGuard } from "@xtarwall/xdefend";
//   import { attachIdp } from "./identity-provider-webhook.mjs";
//   const guard = createLiveGuard({ decoys, onEvent: attachIdp() });
import { toEcs } from "@xtarwall/xdefend";
import { createBatcher } from "./batcher.mjs";

export function attachIdp() {
  const url = process.env.IDP_WEBHOOK_URL;       // your IdP's inbound hook, or your own "security actions" endpoint
  const token = process.env.IDP_WEBHOOK_TOKEN;

  // Small batch, quick flush: these are high-signal and you want them acted on fast.
  const batcher = createBatcher({
    maxBatch: 20,
    flushMs: 500,
    async send(events) {
      const alerts = events.map((ev) => ({
        reason: ev.type === "decoy_hit" ? "decoy-credential-presented" : "proven-path-blocked",
        ...toEcs(ev, { productVersion: process.env.APP_VERSION }),
        // your handler resolves the session/user from source.ip in YOUR logs, then suspends or steps up
        recommended_action: "step-up-or-suspend",
      }));
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ alerts }) });
      if (!res.ok) throw new Error(`IdP webhook ${res.status}`);
    },
  });
  attachIdp._batcher = batcher;

  // Only forward the high-signal events to the identity provider; ignore ordinary rule matches.
  return (event) => { if (event.type === "decoy_hit" || event.type === "slam_blocked") batcher.push(event); };
}
