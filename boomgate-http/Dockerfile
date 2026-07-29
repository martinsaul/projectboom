FROM golang:1.25-alpine AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /boomgate-http ./cmd/boomgate-http

FROM alpine:3.21
RUN apk add --no-cache ca-certificates msmtp
COPY --from=builder /boomgate-http /usr/local/bin/boomgate-http
COPY bombs/ /bombs/
EXPOSE 80
ENTRYPOINT ["/usr/local/bin/boomgate-http"]
