// @ts-self-types="./index.d.ts"
// @xtarwall/xdefend: the in-app guard (guard.js), its request rules (rules.js) and the decoy guard (client.js).
// Plain JavaScript, no dependencies, no network code: Node 20+ (Express, Connect, node:http) and Cloudflare Workers.
// Reporting to a console is the separate @xtarwall/xdefend-console plug-in (createLiveGuard({ reporter })). Each file can also be copied into an app on its own (guard.js needs rules.js next to it).
export { createLiveGuard, sourceKey } from "./guard.js";
export { RULES, RULE_IDS, CONSOLE_TOGGLES, requestContext, matchRules } from "./rules.js";
export { createDecoyGuard, canarySha256 } from "./client.js";
