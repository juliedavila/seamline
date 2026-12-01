# Builds one Seamline binary into a minimal, non-root image.
# Build context is the repository root:
#   docker build -f deploy/local/Dockerfile --build-arg CMD=seamline-proxy .
FROM golang:1.24 AS build
ARG CMD
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY spec ./spec
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/${CMD}

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/app /app
ENTRYPOINT ["/app"]
