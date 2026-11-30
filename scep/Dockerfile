# micromdm/scep (MIT) built from its tagged source - there is no official image
# Cross-compiles on the build machine (fast multi-arch builds, no emulation)
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go install github.com/micromdm/scep/v2/cmd/scepserver@v2.3.0 \
 && mkdir /out && cp $(find /go/bin -type f -name scepserver) /out/
FROM alpine:3.22
RUN adduser -D -u 10002 scep && mkdir /depot && chown scep /depot
COPY --from=build /out/scepserver /usr/bin/scepserver
COPY verify.sh /usr/bin/scep-verify
COPY entrypoint.sh /usr/bin/omdm-scep
RUN chmod 755 /usr/bin/scep-verify /usr/bin/omdm-scep
USER scep
EXPOSE 8080
ENTRYPOINT ["/usr/bin/omdm-scep"]
