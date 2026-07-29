FROM golang:1.25-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /boomgate-ssh ./cmd/boomgate-ssh

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && \
    mkdir -p /data /var/log/boomgate /root/.wallet

# Bake the killswitch bait into the image layer
COPY seed_phrase.txt /root/.wallet/seed_phrase.txt

COPY --from=builder /boomgate-ssh /usr/local/bin/boomgate-ssh

EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/boomgate-ssh"]
