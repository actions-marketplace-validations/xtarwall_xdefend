# XDefend front door: the guard as a small reverse proxy in front of any app (any language, any framework).
# Build from the repository root:   docker build -f front/proxy/Dockerfile -t xdefend-front .
# Run:   docker run -p 8080:8080 -e XDEFEND_UPSTREAM=http://your-app:8000 -e XDEFEND_MODE=observe xdefend-front
# Forward-auth (your nginx / Traefik / Caddy / Envoy asks it):
#        docker run -e XDEFEND_FRONT_MODE=auth -e XDEFEND_AUTH_PROXY=nginx -e XDEFEND_TRUSTED_PROXIES=private xdefend-front
#
# Base: the official Node 24 LTS Alpine image, pinned by its multi-arch index digest (node:24-alpine as resolved on
# 17 Dec 2026). Renew the digest when you take a newer Node: docker buildx imagetools inspect node:24-alpine
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f

WORKDIR /app
ENV NODE_ENV=production
# only what the proxy runs: the guard (no network code), the front-door helpers and the proxy. No npm install: there
# are no dependencies. Files stay owned by root, so the process cannot rewrite them.
COPY package.json index.js guard.js rules.js client.js feeds.js identity.js LICENSE NOTICE ./
COPY front/shared.js front/traps.js front/traps-core.js front/server.js front/
COPY front/proxy/proxy.js front/proxy/server.js front/proxy/
COPY front/auth/auth.js front/auth/server.js front/auth/

USER node
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.XDEFEND_PORT||process.env.PORT||8080)+(process.env.XDEFEND_HEALTH_PATH||'/__xdefend/health')).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
# XDEFEND_FRONT_MODE=proxy (default) runs the reverse proxy; XDEFEND_FRONT_MODE=auth runs the forward-auth endpoint
CMD ["node", "front/server.js"]
