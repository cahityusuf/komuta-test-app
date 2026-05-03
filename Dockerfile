# ── Stage 1: build ───────────────────────────────────────────────────────
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
# CGO off so the resulting binary is fully static and the runtime image
# can stay distroless / scratch-thin.
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -trimpath \
    -o /out/komuta-test-app .

# ── Stage 2: runtime ─────────────────────────────────────────────────────
# alpine (not scratch) so the security violation triggers actually have a
# shell, /etc/shadow, and a package manager to attempt against — that's
# the whole point of the test image.
FROM alpine:3.20
RUN addgroup -S app && adduser -S -G app app

# Drop the binary and a fresh, predictable home for the runtime user.
COPY --from=build /out/komuta-test-app /usr/local/bin/komuta-test-app

USER app
WORKDIR /home/app

ENV PORT=8080
EXPOSE 8080

# APP_VERSION is read at startup; pass it through Komuta's deploy form
# so the test cycles can label "v1.0 / v1.1-bug / v1.2-fix" releases.
ENV APP_VERSION=v0.0.0-dev

ENTRYPOINT ["/usr/local/bin/komuta-test-app"]
