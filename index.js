// @ts-self-types="./index.d.ts"
// @xtarwall/xdefend: the in-app guard (guard.js), its request rules (rules.js) and the decoy guard (client.js).
// Plain JavaScript, no dependencies, no network code: Node 20+ (Express, Connect, node:http) and Cloudflare Workers.
// Reporting to a console is the separate @xtarwall/xdefend-console plug-in (createLiveGuard({ reporter })). Each file can also be copied into an app on its own (guard.js needs rules.js next to it).
// Feeds to a SIEM / SOAR / identity provider: the guard's onEvent callback (local, off by default) plus the pure OCSF / ECS / SIEM formatters in feeds.js. The guard adds no network code; shipping is the host app's own job (examples/feeds).
export { createLiveGuard, sourceKey } from "./guard.js";
export { RULES, RULE_IDS, CONSOLE_TOGGLES, requestContext, matchRules } from "./rules.js";
export { createDecoyGuard, canarySha256, mintCanaries, CANARY_LOCATIONS } from "./client.js";
// Pure formatters (no network code): map one onEvent event into OCSF / ECS / a flat SIEM row. See feeds.js.
export { toOcsf, toEcs, toSiemEvent, feedSeverity, describeFeedEvent, SIEM_COLUMNS } from "./feeds.js";
// Optional identity helper (no network code; not imported by guard.js): HMAC-SHA-256 an identity value into the opaque
// token the guard's denyList / identityOf compare. See identity.js.
export { hashIdentity, avadIdentity } from "./identity.js";
// Pure mapper (no network code; not imported by guard.js): one onEvent event -> one AVAD 0.2 event (open agent-defence
// spec, level 1). See avad.js.
export { toAvad, avadInert, AVAD_SPEC, AVAD_CAPS, AVAD_RESPONSES } from "./avad.js";
// One opaque-token identity list shared by every guard you run (off by default; no network code; not imported by guard.js).
export { createIdentityList, isIdentityToken, IDENTITY_LIST_FORMAT, IDENTITY_LIST_LIMITS } from "./identity-list.js";
