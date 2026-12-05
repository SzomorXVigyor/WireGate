# ==========================================
# Stage 1: Build Stage
# ==========================================
FROM golang:1.26.11-alpine3.23 AS builder

WORKDIR /src

COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/

RUN go test -v ./...
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/wiregate ./cmd/wiregate

# ==========================================
# Stage 2: Runtime Stage
# ==========================================
FROM alpine:3.23 AS wiregate

RUN apk add --no-cache wireguard-tools iproute2 iptables ca-certificates

COPY --from=builder /out/wiregate /usr/local/bin/wiregate

EXPOSE 51820/udp 9100/tcp

HEALTHCHECK --interval=15s --timeout=5s --retries=3 \
  CMD ["/usr/local/bin/wiregate", "-healthcheck"]

ENTRYPOINT ["/usr/local/bin/wiregate"]
