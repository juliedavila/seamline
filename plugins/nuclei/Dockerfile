# The Nuclei plugin image: the Seamline adapter, the upstream scanner and a
# curated template pack. Build context is the repository root:
#   docker build -f plugins/nuclei/Dockerfile .
# The compiler runs natively and cross-compiles for the image's platform.
FROM --platform=$BUILDPLATFORM golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80 AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY spec ./spec
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/plugin ./cmd/plugin-nuclei

# Pinned to the version the adapter was verified against in CI. Before
# relying on this image, pin the base image to a digest as well.
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb
COPY --from=build /out/plugin /usr/local/bin/seamline-plugin
# Only templates in this directory run. Community templates are not pulled
# at run time: the sandbox has no route to fetch them, by design.
COPY plugins/nuclei/templates /opt/seamline/templates
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/seamline-plugin"]
