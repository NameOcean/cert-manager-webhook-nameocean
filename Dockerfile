FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w" -o /webhook .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source=https://github.com/NameOcean/cert-manager-webhook-nameocean
LABEL org.opencontainers.image.description="cert-manager DNS-01 solver for NameOcean DNS"
LABEL org.opencontainers.image.licenses=Apache-2.0
COPY --from=build /webhook /webhook
USER 65532:65532
ENTRYPOINT ["/webhook"]
