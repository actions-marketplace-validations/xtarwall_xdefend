# Ship XDefend events to a SIEM / SOAR / identity provider

XDefend's guard has **no network code** — that is its promise ("no dependencies, no network code"). It never sends
anything anywhere. To forward its live security events to a SIEM, a SOAR or an identity provider, you wire the guard's
local `onEvent` callback to **your own app's network client**. The guard hands you a minimal, PII-light event (a rule
id, the action, the method, the path *without* its query, the IP / ASN / country, the user agent, a timestamp — never a
body, never a query string). You turn it into OCSF, ECS or a flat SIEM row with the pure formatters in
`@xtarwall/xdefend` (`toOcsf`, `toEcs`, `toSiemEvent`), and ship it. **The network here is yours, not the guard's.**

Two rules make this safe:

1. **`onEvent` must return fast.** It runs inline (fire-and-forget, like the console reporter). Do not `await` a network
   call inside it. Push the event onto an in-memory queue and flush the queue on a timer / size threshold — see
   `batcher.mjs`. A naïve "POST each event" turns an attack (many matches a second) into an outbound flood.
2. **Fail open.** A send that throws or rejects must never reach the request. `onEvent` already catches that for you
   (the error goes to your `onError`), but keep your own flush loop from throwing on a bad response too.

| File | What it shows |
|---|---|
| `batcher.mjs` | A tiny bounded, batched queue (no dependencies). Reused by every recipe below. |
| `ship-to-siem.mjs` | `onEvent` → OCSF / ECS lines to a generic SIEM webhook, **Splunk HEC** and **Microsoft Sentinel** (Logs Ingestion API). |
| `ship-to-soar.mjs` | `onEvent` → a SOAR webhook (e.g. Tines / Torq / a playbook trigger), one OCSF finding per call. |
| `identity-provider-webhook.mjs` | On a decoy / canary hit (a stolen credential presented), tell your **identity provider** (Okta / Auth0 / Entra) to step-up or suspend. |

None of these files are part of the npm/JSR package; they are copy-and-adapt recipes. Replace the URLs and tokens with
your own (read them from the environment; never hard-code a secret).

**Node vs Cloudflare Workers.** These recipes use a `setTimeout`-based batcher, which fits a long-lived **Node** server.
In a **Worker** there is no process between requests for a timer to fire in, so a queue would be lost. There, make
`onEvent` **return the send promise** (one event, or a tiny per-request batch), so the Worker's `waitUntil` keeps it
alive past the response:

```js
import { toEcs } from "@xtarwall/xdefend";
const guard = createLiveGuard({ onEvent: (ev) => fetch(SIEM_URL, { method: "POST", body: JSON.stringify(toEcs(ev)) }) });
```
