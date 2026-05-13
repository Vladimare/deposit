FROM node:20-alpine AS builder

WORKDIR /app
COPY package.json tsconfig.json ./
RUN npm install
COPY src ./src
RUN npm run build

# ── Production image ──
FROM node:20-alpine

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY --from=builder /app/dist ./dist
COPY public ./public

# Data volume for the encrypted vault file
VOLUME ["/app/data"]

ENV PORT=3000
EXPOSE 3000

CMD ["node", "dist/server.js"]
