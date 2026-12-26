# Zero-dependency JustFixIt.AI independent transparency witness (ADR-033 / OSS-5)
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json tsconfig.json ./
COPY src ./src
RUN npm install --no-save --no-audit --no-fund typescript@5.9.3 @types/node@22.19.15 && npx --no-install tsc

FROM node:22-alpine AS runtime
RUN addgroup -S witness && adduser -S -G witness witness
WORKDIR /app
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/dist ./dist
RUN mkdir -p /data && chown -R witness:witness /data /app
USER witness

ENV WITNESS_PRIMARY_URL=https://updates.justfixit.ai
ENV WITNESS_MANIFEST_ALIAS_URL=https://justfixit.ai/downloads/manifest.json
ENV WITNESS_LOG_PATH=/data/witness-log.jsonl
ENV WITNESS_INTERVAL_SECONDS=3600
ENV WITNESS_EXPIRY_WARN_DAYS=30

CMD ["node", "dist/cli.js", "watch"]
