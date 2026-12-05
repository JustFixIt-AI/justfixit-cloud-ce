# Multi-stage Dockerfile for JustFixIt Cloud Community Edition (Apache-2.0)
# Build from the repository root:
#   docker build -f packages/cloud-ce/Dockerfile -t justfixit-cloud-ce .
FROM node:22.14-alpine AS builder
WORKDIR /app
RUN corepack enable
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml tsconfig.base.json ./
COPY packages/shared-types packages/shared-types
COPY packages/ai-providers packages/ai-providers
COPY packages/jfx-lang packages/jfx-lang
COPY packages/cloud-ce packages/cloud-ce
RUN pnpm install --frozen-lockfile --filter @justfixit/cloud-ce...
RUN pnpm --filter @justfixit/cloud-ce... build
RUN pnpm --filter @justfixit/cloud-ce --prod --legacy deploy /app/prod

FROM node:22.14-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8080
COPY --from=builder /app/prod ./
USER node
EXPOSE 8080
CMD ["node", "dist/index.js"]
