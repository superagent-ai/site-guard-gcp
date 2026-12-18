FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/site-guard-gcp .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/superagent-ai/site-guard-gcp"
LABEL org.opencontainers.image.description="Superagent Site Guard Service Extensions Traffic Callout for Google Cloud"
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=builder /out/site-guard-gcp /site-guard-gcp
ENV PORT=8080
ENV HEALTH_PORT=8081
EXPOSE 8080 8081
ENTRYPOINT ["/site-guard-gcp"]
