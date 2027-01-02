FROM golang:1.25-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/pgseam .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/glacerous/pgseam" \
      org.opencontainers.image.description="PostgreSQL wire-protocol proxy that catches transaction-pooling bugs and RDS Proxy pinning triggers in CI" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /out/pgseam /usr/local/bin/pgseam
ENTRYPOINT ["pgseam"]
