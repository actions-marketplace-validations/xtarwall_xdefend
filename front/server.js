#!/usr/bin/env node
// The front-door image's entry point: XDEFEND_FRONT_MODE picks what this container runs.
//   proxy (default)  the reverse proxy: guards every request and forwards it to XDEFEND_UPSTREAM (front/proxy/server.js)
//   auth             the forward-auth check endpoint your own proxy asks (nginx, Traefik, Caddy, Envoy; front/auth/server.js)
const mode = String(process.env.XDEFEND_FRONT_MODE || "proxy").trim().toLowerCase();
if (mode === "auth") await import("./auth/server.js");
else if (mode === "proxy") await import("./proxy/server.js");
else { console.error(`xdefend: XDEFEND_FRONT_MODE must be proxy or auth (got "${process.env.XDEFEND_FRONT_MODE}")`); process.exit(2); }
