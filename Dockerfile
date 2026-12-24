FROM --platform=$BUILDPLATFORM docker.io/oven/bun:1-alpine AS deps
WORKDIR /app
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production

FROM docker.io/library/node:24-alpine
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json server.js ./
USER node
ENV NODE_ENV=production
EXPOSE 3000
ENTRYPOINT ["node", "server.js"]
