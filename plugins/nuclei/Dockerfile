# The Nuclei plugin image: the Seamline adapter, the upstream scanner and a
# curated template pack. Build context is the repository root:
#   docker build -f plugins/nuclei/Dockerfile .
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
COPY spec ./spec
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/plugin ./cmd/plugin-nuclei

# Pinned to the version the adapter was verified against in CI. Before
# relying on this image, pin the base image to a digest as well.
FROM projectdiscovery/nuclei:v3.11.1
COPY --from=build /out/plugin /usr/local/bin/seamline-plugin
# Only templates in this directory run. Community templates are not pulled
# at run time: the sandbox has no route to fetch them, by design.
COPY plugins/nuclei/templates /opt/seamline/templates
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/seamline-plugin"]
