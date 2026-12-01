# The Schemathesis plugin image: the Seamline adapter plus the upstream tool.
# Python lives only here, inside the plugin image; the harness core is Go.
# Build context is the repository root:
#   docker build -f plugins/schemathesis/Dockerfile .
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY spec ./spec
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/plugin ./cmd/plugin-schemathesis

FROM python:3.13-slim
# Pinned to the version the adapter's report parser was written against.
# Before relying on this image, pin by hash (pip --require-hashes) and pin
# the base image to a digest.
RUN pip install --no-cache-dir schemathesis==4.34.4 \
    && useradd --uid 65532 --create-home plugin
COPY --from=build /out/plugin /usr/local/bin/seamline-plugin
USER 65532
ENTRYPOINT ["/usr/local/bin/seamline-plugin"]
