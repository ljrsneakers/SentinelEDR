# ---- build stage: compile the SPA to static assets ----
# NOTE: intentionally no `# syntax=docker/dockerfile:1` directive — pulling the
# external frontend image is fragile behind China registry mirrors and this
# Dockerfile uses only stock instructions that BuildKit's built-in frontend
# already supports.
FROM node:20-alpine AS build
WORKDIR /app

# Install deps first (cache-friendly): copy manifests, then install. Use
# `npm ci` when a lockfile is present, else fall back to `npm install`.
COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi

# Copy the rest and build (type-check + vite build).
COPY . .
RUN npm run build

# ---- runtime stage: nginx serving the built SPA ----
FROM nginx:1.27-alpine AS runtime
# SPA history-mode fallback + /api reverse proxy config.
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY security-headers.conf /etc/nginx/security-headers.conf
COPY access-log.conf /etc/nginx/conf.d/00-sentineledr-access-log.conf
COPY --from=build /app/dist /usr/share/nginx/html

# Non-root: nginx:alpine already drops to the `nginx` user for workers.
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1/ >/dev/null 2>&1 || exit 1
CMD ["nginx", "-g", "daemon off;"]
