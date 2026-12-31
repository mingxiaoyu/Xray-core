# syntax=docker/dockerfile:latest
FROM --platform=$BUILDPLATFORM golang:latest AS build

# Build xs
WORKDIR /src
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH CGO_ENABLED=0 go build -o xs -trimpath -buildvcs=false -gcflags="all=-l=4" -ldflags "-s -w -buildid=" ./main

# Download geodat into a staging directory
ADD https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip-full.dat /tmp/geodat/geoip.dat
ADD https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geosite-expand.dat /tmp/geodat/geosite.dat

RUN mkdir -p /tmp/empty

# Create config files with empty JSON content
RUN mkdir -p /tmp/usr/local/etc/xs
RUN cat <<EOF >/tmp/usr/local/etc/xs/00_log.json
{
  "log": {
    "error": "/var/log/xs/error.log",
    "logLevel": "warning",
    "access": "none",
    "dnsLog": false
  }
}
EOF
RUN echo '{}' >/tmp/usr/local/etc/xs/01_api.json
RUN echo '{}' >/tmp/usr/local/etc/xs/02_dns.json
RUN echo '{}' >/tmp/usr/local/etc/xs/03_routing.json
RUN echo '{}' >/tmp/usr/local/etc/xs/04_policy.json
RUN echo '{}' >/tmp/usr/local/etc/xs/05_inbounds.json
RUN echo '{}' >/tmp/usr/local/etc/xs/06_outbounds.json
RUN echo '{}' >/tmp/usr/local/etc/xs/07_stats.json
RUN echo '{}' >/tmp/usr/local/etc/xs/08_fakedns.json
RUN echo '{}' >/tmp/usr/local/etc/xs/09_metrics.json
RUN echo '{}' >/tmp/usr/local/etc/xs/10_observatory.json
RUN echo '{}' >/tmp/usr/local/etc/xs/11_geodata.json
RUN echo '{}' >/tmp/usr/local/etc/xs/12_env.json
RUN echo '{}' >/tmp/usr/local/etc/xs/99_version.json

# Build finally image
FROM gcr.io/distroless/static:nonroot

COPY --from=build --chown=0:0 --chmod=755 /src/xs /usr/local/bin/xs
COPY --from=build --chown=65532:65532 --chmod=755 /tmp/empty /usr/local/share/xs
COPY --from=build --chown=65532:65532 --chmod=644 /tmp/geodat/*.dat /usr/local/share/xs/
COPY --from=build --chown=0:65532 --chmod=750 /tmp/empty /usr/local/etc/xs
COPY --from=build --chown=0:65532 --chmod=640 /tmp/usr/local/etc/xs/*.json /usr/local/etc/xs/
COPY --from=build --chown=65532:65532 --chmod=700 /tmp/empty /var/log/xs

VOLUME /usr/local/etc/xs
VOLUME /var/log/xs

ARG TZ=Etc/UTC
ENV TZ=$TZ

ENTRYPOINT [ "/usr/local/bin/xs" ]
CMD [ "-confdir", "/usr/local/etc/xs/" ]
