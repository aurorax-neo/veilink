ARG NPM_REGISTRY=https://registry.npmjs.org
ARG APK_MIRROR=https://dl-cdn.alpinelinux.org/alpine

# ============ 前端构建 ============
FROM --platform=$BUILDPLATFORM node:22-alpine3.23 AS build-web
WORKDIR /src/frontend
ARG NPM_REGISTRY
RUN npm config set registry ${NPM_REGISTRY}
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ============ 后端构建 ============
FROM rust:alpine3.21 AS build-backend
WORKDIR /src/backend
ARG APK_MIRROR
RUN if [ -n "$APK_MIRROR" ] && [ "$APK_MIRROR" != "https://dl-cdn.alpinelinux.org/alpine" ]; then printf '%s/v3.21/main\n%s/v3.21/community\n' "$APK_MIRROR" "$APK_MIRROR" > /etc/apk/repositories; fi \
 && apk add --no-cache build-base musl-dev pkgconfig
COPY VERSION /src/VERSION
COPY backend/ ./
COPY --from=build-web /src/frontend/dist ./internal/webui/dist/
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ARG SOURCE_URL=unknown
RUN VEILINK_VERSION=${VERSION} VEILINK_COMMIT=${COMMIT} cargo build --release --locked \
 && mkdir -p /out \
 && cp target/release/veilink /out/veilink

# ============ 统一镜像运行环境 ============
FROM alpine:3.23 AS backend
ARG APK_MIRROR
ARG VERSION=dev
ARG COMMIT=unknown
ARG SOURCE_URL=unknown
RUN if [ -n "$APK_MIRROR" ] && [ "$APK_MIRROR" != "https://dl-cdn.alpinelinux.org/alpine" ]; then printf '%s/v3.23/main\n%s/v3.23/community\n' "$APK_MIRROR" "$APK_MIRROR" > /etc/apk/repositories; fi \
 && apk add --no-cache ca-certificates tzdata sqlite su-exec curl \
 && mkdir -p /data \
 && adduser -D -u 65532 -g 65532 veilink \
 && chown -R veilink:veilink /data
LABEL org.opencontainers.image.title="veilink-backend" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.source="${SOURCE_URL}"
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/local/share/doc/veilink/
COPY docker/docker-entrypoint.sh docker/docker-healthcheck.sh /usr/local/bin/
COPY --from=build-backend /out/veilink /usr/local/bin/veilink
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh /usr/local/bin/docker-healthcheck.sh
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["master"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/docker-healthcheck.sh"]


# ============ 统一镜像（单二进制内嵌前端，master 开箱即用） ============
FROM backend AS unified
ARG VERSION=dev
ARG COMMIT=unknown
ARG SOURCE_URL=unknown
LABEL org.opencontainers.image.title="veilink" \
      org.opencontainers.image.description="Veilink master/node/server/client single binary with embedded web UI" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.source="${SOURCE_URL}"
