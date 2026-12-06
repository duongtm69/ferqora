# Digest-pinned non-root Node.js 22 runtime for out-of-process FERQORA Extensions
FROM node:22-alpine@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY ferqora.extension.json ./

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8787

USER node
EXPOSE 8787

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD wget -qO- http://127.0.0.1:8787/healthz || exit 1

CMD ["node", "./src/server.mjs"]
