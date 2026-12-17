# syntax=docker/dockerfile:1
# Stage 1: Build
# Use --platform=$BUILDPLATFORM so the builder always runs natively on the CI host (amd64).
# TARGETARCH/TARGETOS/TARGETVARIANT are injected by BuildKit for cross-compilation via GOOS/GOARCH below.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:5f45016684b61f62471a0fb44e9f5db16a4583df2cd2897c8e601123415c124d AS builder

RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /src
RUN mkdir -p /data-init
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown
RUN GOARM=${TARGETVARIANT#v} CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildDate=${BUILD_DATE}" \
    -o /out/cs-unifi-bouncer-pro \
    ./cmd/bouncer
RUN mkdir -p /out/data-init

# Stage 2: Distroless runtime
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="cs-unifi-bouncer-pro" \
      org.opencontainers.image.description="Production-grade CrowdSec bouncer for UniFi network controllers" \
      org.opencontainers.image.url="https://github.com/developingchet/cs-unifi-bouncer-pro" \
      org.opencontainers.image.source="https://github.com/developingchet/cs-unifi-bouncer-pro" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.licenses="MIT"

COPY --from=builder /out/cs-unifi-bouncer-pro /cs-unifi-bouncer-pro
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder --chown=65532:65532 /out/data-init /data

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
    CMD ["/cs-unifi-bouncer-pro", "healthcheck"]

# Expose Prometheus metrics and health endpoints
EXPOSE 9090 8081

ENTRYPOINT ["/cs-unifi-bouncer-pro"]
CMD ["run"]
