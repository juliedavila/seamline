# The Nuclei plugin image: the Seamline adapter, the upstream scanner and a
# curated template pack. Build context is the repository root:
#   docker build -f plugins/nuclei/Dockerfile .
# The compiler runs natively and cross-compiles for the image's platform.
FROM --platform=$BUILDPLATFORM golang:1.27@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY spec ./spec
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/plugin ./cmd/plugin-nuclei

# Pinned, by version and digest, to what the adapter was verified against in CI.
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
COPY --from=build /out/plugin /usr/local/bin/seamline-plugin
# Only templates in this directory run. Community templates are not pulled
# at run time: the sandbox has no route to fetch them, by design.
COPY plugins/nuclei/templates /opt/seamline/templates
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/seamline-plugin"]
