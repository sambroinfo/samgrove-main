# Build the React/Vite frontend with the repository's Bun lockfile.
FROM oven/bun:1 AS build
WORKDIR /app

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

COPY . .
RUN bun run build

# Keep the runtime image limited to production dependencies and built assets.
FROM oven/bun:1-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8080

COPY package.json bun.lock ./
RUN bun install --production --frozen-lockfile

COPY --from=build /app/server.ts ./server.ts
COPY --from=build /app/src ./src
COPY --from=build /app/dist ./dist

EXPOSE 8080
CMD ["bun", "run", "server.ts"]
