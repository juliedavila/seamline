# The Schemathesis plugin image: the Seamline adapter plus the upstream tool.
# Python lives only here, inside the plugin image; the harness core is Go.
# Build context is the repository root:
#   docker build -f plugins/schemathesis/Dockerfile .
# The compiler runs natively and cross-compiles for the image's platform.
FROM --platform=$BUILDPLATFORM golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY spec ./spec
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/plugin ./cmd/plugin-schemathesis

FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
# Pinned to the version the adapter's report parser was written against.
# Every Python package is installed at an exact version and checked against
# a hash. To change a version, edit requirements.in and regenerate
# requirements.txt with the command at the top of that file.
COPY plugins/schemathesis/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt \
    && useradd --uid 65532 --create-home plugin
COPY --from=build /out/plugin /usr/local/bin/seamline-plugin
USER 65532
ENTRYPOINT ["/usr/local/bin/seamline-plugin"]
