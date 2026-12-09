# Multi-stage Dockerfile for JustFixIt Cloud Community Edition (Apache-2.0)
# Build from the repository root:
#   docker build -f packages/cloud-ce/Dockerfile -t justfixit-cloud-ce .
FROM node:22.14-alpine AS builder
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@10.34.5 --activate
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml tsconfig.base.json ./
COPY packages/shared-types/package.json packages/shared-types/package.json
COPY packages/signing/package.json packages/signing/package.json
COPY packages/ai-providers/package.json packages/ai-providers/package.json
COPY packages/jfx-lang/package.json packages/jfx-lang/package.json
COPY packages/sdk/javascript/package.json packages/sdk/javascript/package.json
COPY packages/cloud-ce/package.json packages/cloud-ce/package.json
RUN pnpm install --frozen-lockfile --filter @justfixit/cloud-ce...
COPY packages/shared-types packages/shared-types
COPY packages/signing packages/signing
COPY packages/ai-providers packages/ai-providers
COPY packages/jfx-lang packages/jfx-lang
COPY packages/cloud-ce packages/cloud-ce
RUN pnpm --filter @justfixit/shared-types build
RUN pnpm --filter @justfixit/signing build
RUN pnpm --filter @justfixit/ai-providers build
RUN pnpm --filter @justfixit/jfx-lang build
RUN pnpm --filter @justfixit/cloud-ce build
RUN pnpm --filter @justfixit/cloud-ce --prod --legacy deploy /app/prod

FROM node:22.14-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8080
COPY --from=builder /app/prod ./
USER node
EXPOSE 8080
CMD ["node", "dist/index.js"]
