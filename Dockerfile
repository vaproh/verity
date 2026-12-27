# syntax=docker/dockerfile:1
# Verity is built from committed frontend bundles and asset packs, so the
# image build needs Go only — no Node.js stage and no runtime Node.js.
# The build stage runs on the build host's platform and cross-compiles for the
# target platform (pure Go, CGO disabled), so multi-arch builds need no QEMU.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w -X main.Version=${VERSION}" \
    -o /out/verity ./cmd/verity

FROM alpine:3.22

RUN apk add --no-cache ca-certificates tzdata wget \
    && addgroup -g 10001 -S verity \
    && adduser -u 10001 -S -G verity -h /data verity \
    && mkdir -p /data/assets \
    && chown -R verity:verity /data

COPY --from=build /out/verity /usr/local/bin/verity

USER verity
ENV VERITY_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/verity"]
CMD ["serve"]
