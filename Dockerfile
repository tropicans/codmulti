FROM node:20-bookworm-slim

WORKDIR /app

COPY package.json package-lock.json ./
COPY tsconfig.json tsconfig.scripts.json eslint.config.js ./
COPY scripts ./scripts
COPY lib ./lib
COPY vendor ./vendor
COPY config ./config
COPY assets ./assets
COPY index.ts README.md LICENSE ./

RUN npm ci && npm run build && npm prune --omit=dev

ENV NODE_ENV=production
ENV CODEX_MULTI_AUTH_DIR=/data
ENV CODEX_AUTH_CALLBACK_HOST_BIND=0.0.0.0

EXPOSE 1455 1456

VOLUME ["/data"]

CMD ["node", "scripts/codex-multi-auth.js", "auth", "web", "--host", "0.0.0.0", "--no-open"]
