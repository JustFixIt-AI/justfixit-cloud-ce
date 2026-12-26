# Zero-dependency JustFixIt.AI volunteer signed read-only mirror node (ADR-029)
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm ci --no-audit --no-fund --ignore-scripts && npx tsc

FROM node:22-alpine AS runtime
RUN addgroup -S mirror && adduser -S -G mirror mirror
WORKDIR /app
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/dist ./dist
RUN mkdir -p /data && chown -R mirror:mirror /data /app
USER mirror

ENV MIRROR_HOST=0.0.0.0
ENV MIRROR_PORT=8090
ENV MIRROR_DATA_DIR=/data
ENV MIRROR_UPSTREAM_URL=https://updates.justfixit.ai
ENV MIRROR_SYNC_INTERVAL_SECONDS=21600

EXPOSE 8090
HEALTHCHECK --interval=60s --timeout=5s --start-period=60s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8090/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "dist/cli.js", "serve"]
