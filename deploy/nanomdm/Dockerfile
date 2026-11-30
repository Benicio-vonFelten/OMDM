# NanoMDM (MIT, github.com/micromdm/nanomdm) built from its tagged source, plus a small start script that reads
# the secrets OMDM generates - so the Docker-only setup needs no .env with secrets.
# Cross-compiles on the build machine (fast multi-arch builds, no emulation)
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go install github.com/micromdm/nanomdm/cmd/nanomdm@v0.9.0 \
 && mkdir /out && cp $(find /go/bin -type f -name nanomdm) /out/
FROM alpine:3.22
RUN adduser -D -u 10003 nanomdm && mkdir -p /app/dbkv && chown nanomdm /app/dbkv
COPY --from=build /out/nanomdm /usr/bin/nanomdm
COPY entrypoint.sh /usr/bin/omdm-nanomdm
RUN chmod 755 /usr/bin/omdm-nanomdm
USER nanomdm
EXPOSE 9000
ENTRYPOINT ["/usr/bin/omdm-nanomdm"]
