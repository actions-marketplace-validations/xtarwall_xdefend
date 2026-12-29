# XDefend front door: the guard as a small reverse proxy in front of any app (any language, any framework).
# Build from the repository root:   docker build -f front/proxy/Dockerfile -t xdefend-front .
# Run:   docker run -p 8080:8080 -e XDEFEND_UPSTREAM=http://your-app:8000 -e XDEFEND_MODE=observe xdefend-front
# Forward-auth (your nginx / Traefik / Caddy / Envoy asks it):
#        docker run -e XDEFEND_FRONT_MODE=auth -e XDEFEND_AUTH_PROXY=nginx -e XDEFEND_TRUSTED_PROXIES=private xdefend-front
#
# Base: the official Node 24 LTS Debian slim image, pinned by its multi-arch index digest (node:24-slim as resolved on
# 27 Dec 2026; linux/amd64 and linux/arm64). Renew the digest when you take a newer Node:
#   docker buildx imagetools inspect node:24-slim
# Config is by environment variables only; nothing secret is copied in. The root file system can be read-only
# (docker run --read-only): the process writes nothing to disk.
FROM node:24-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202

WORKDIR /app
ENV NODE_ENV=production
# no package manager in the running image: the proxy has no dependencies, so npm, npx and corepack are only attack surface
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
      /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
# only what the proxy runs: the guard (no network code), the front-door helpers and the proxy. No npm install: there
# are no dependencies. Files stay owned by root, so the process cannot rewrite them.
COPY package.json index.js guard.js rules.js client.js feeds.js identity.js identity-list.js avad.js LICENSE NOTICE ./
COPY front/shared.js front/traps.js front/traps-core.js front/server.js front/
COPY front/proxy/proxy.js front/proxy/server.js front/proxy/honeytokens.js front/proxy/
COPY front/auth/auth.js front/auth/server.js front/auth/

LABEL org.opencontainers.image.source="https://github.com/xtarwall/xdefend" \
      org.opencontainers.image.title="xdefend-front" \
      org.opencontainers.image.description="XDefend front door: the request guard as a reverse proxy or forward-auth check in front of any app" \
      org.opencontainers.image.licenses="Apache-2.0"
USER node
EXPOSE 8080
STOPSIGNAL SIGTERM
# the probe goes to XDEFEND_HOST when it names one host (a container IP, ::1, an IPv6-only bind), else 127.0.0.1 (the
# default 0.0.0.0, and ::, which Node binds dual-stack)
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "const h=process.env.XDEFEND_HOST||'';const a=!h||h==='0.0.0.0'||h==='::'?'127.0.0.1':h.includes(':')?'['+h+']':h;fetch('http://'+a+':'+(process.env.XDEFEND_PORT||process.env.PORT||8080)+(process.env.XDEFEND_HEALTH_PATH||'/__xdefend/health')).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
# XDEFEND_FRONT_MODE=proxy (default) runs the reverse proxy; XDEFEND_FRONT_MODE=auth runs the forward-auth endpoint
CMD ["node", "front/server.js"]
