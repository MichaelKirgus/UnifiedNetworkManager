# Build context is the REPO ROOT (see docker-compose.yml `context: .`) so the
# shared @unm/plugin-sdk package can be copied in alongside this plugin.

# ---- build stage: install + compile + prune — nothing from here ships except
# ---- the copies picked below; the npm cache (~130 MB) never reaches the image.
FROM node:24-alpine AS build
WORKDIR /app

# Shared SDK (contract types + runtime helpers). DevDeps (typescript/jest/
# @babel, ~88 MB) are pruned here; only dist/ ships to the runtime stage.
COPY packages/plugin-sdk/package.json packages/plugin-sdk/tsconfig.json packages/plugin-sdk/
COPY packages/plugin-sdk/src/ packages/plugin-sdk/src/
RUN cd packages/plugin-sdk \
 && npm install --legacy-peer-deps --no-audit --no-fund \
 && npm run build \
 && npm prune --omit=dev --legacy-peer-deps

# Plugin: `npm install` symlinks the file: deps (@unm/plugin-sdk → ../../packages/*).
# The symlink is REPLACED by a real copy — TWICE:
#   1. before `npm run build`: TypeScript 7 fails type resolution
#      (TS2591 'process'/TS2304 globals) when the SDK is a symlink; a real
#      directory compiles clean (verified empirically).
#   2. after `npm prune`: prune re-reifies the lockfile and restores the
#      symlink, so the copy must be re-made post-prune for the runtime layout.
# The SDK copy keeps its pruned prod-only node_modules so the SDK's own deps
# resolve from inside (npm does not hoist file:-linked package deps into the
# plugin's node_modules).
COPY plugins/syslog-collector/package*.json plugins/syslog-collector/tsconfig.json plugins/syslog-collector/
RUN cd plugins/syslog-collector \
 && npm install --legacy-peer-deps --no-audit --no-fund \
 && rm -rf node_modules/@unm/plugin-sdk \
 && cp -r /app/packages/plugin-sdk node_modules/@unm/plugin-sdk

COPY plugins/syslog-collector/src/ plugins/syslog-collector/src/
RUN cd plugins/syslog-collector \
 && npm run build \
 && npm prune --omit=dev --legacy-peer-deps \
 && rm -rf node_modules/@unm/plugin-sdk \
 && cp -r /app/packages/plugin-sdk node_modules/@unm/plugin-sdk \
 && node -e "require('/app/plugins/syslog-collector/node_modules/@unm/plugin-sdk')" \
 && ( timeout -s KILL 30s node -e "require('/app/plugins/syslog-collector/dist/src/index.js')" >/tmp/plugin-smoke.log 2>&1; \
      if grep -qE 'Cannot find module|MODULE_NOT_FOUND|SyntaxError' /tmp/plugin-smoke.log; then \
        echo '--- plugin smoke log (FAILED) ---'; cat /tmp/plugin-smoke.log; exit 1; fi; \
      exit 0 )

# ---- runtime stage: dist + prod node_modules + static assets only ----
FROM node:24-alpine
WORKDIR /app

COPY --from=build /app/plugins/syslog-collector/dist          plugins/syslog-collector/dist
COPY --from=build /app/plugins/syslog-collector/node_modules  plugins/syslog-collector/node_modules
COPY --from=build /app/plugins/syslog-collector/package.json  plugins/syslog-collector/
COPY --from=build /app/packages/plugin-sdk/dist       packages/plugin-sdk/dist
COPY --from=build /app/packages/plugin-sdk/package.json packages/plugin-sdk/

# Static icon assets served at /icons (proxied by the API's GET /plugins/:id/icon).
COPY plugins/syslog-collector/icons/ plugins/syslog-collector/icons/

# Static doc/license assets served at /assets/* (proxied by the API's
# GET /plugins/:id/asset) — referenced from discovery.deviceSupport. Separate
# COPYs: a multi-source COPY would flatten docs/ into the plugin root.
COPY plugins/syslog-collector/LICENSE.md plugins/syslog-collector/
COPY plugins/syslog-collector/docs/ plugins/syslog-collector/docs/

# Run from the plugin dir so `main` (dist/src/index.js) and the copied SDK
# resolve exactly like in local development.
WORKDIR /app/plugins/syslog-collector

EXPOSE 4080
EXPOSE 514/udp
EXPOSE 514/tcp

# Unprivileged runtime user (uid/gid 1001) — the entrypoint wrapper drops to it.
RUN addgroup -g 1001 unm && adduser -u 1001 -G unm -D app \
    && mkdir -p /data/tls && chown -R 1001:1001 /data/tls

# Build tag baked in at image build time (CI sets UNM_BUILD_TAG to the branch or
# release tag; empty = local/dev build). Surfaced via /discover -> Plugins page.
ARG UNM_BUILD_TAG=
ENV UNM_BUILD_TAG=${UNM_BUILD_TAG}

# Privilege-drop helper — joins UNM_DOCKER_GID, drops to `app`, re-execs the app.
COPY scripts/unm-privdrop.js /usr/local/lib/unm-privdrop.js

# UNM entrypoint wrapper — macvlan gateway (UNM_DEFAULT_GATEWAY), data-dir chown
# (UNM_CHOWN_PATHS, skip via UNM_SKIP_CHOWN=1) and privilege drop to `app`
# (opt out with UNM_RUN_AS_ROOT=1). See scripts/docker-entrypoint.sh.
COPY scripts/docker-entrypoint.sh /usr/local/bin/unm-entrypoint.sh
RUN chmod +x /usr/local/bin/unm-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/unm-entrypoint.sh"]

CMD ["npm", "start"]
