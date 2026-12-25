# syntax=docker/dockerfile:1
# Verity is built from committed frontend bundles and asset packs, so the
# image build needs Go only — no Node.js stage and no runtime Node.js.
FROM golang:1.26-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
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
