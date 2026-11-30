# micromdm/scep (MIT) built from its tagged source - there is no official image
FROM golang:1.24-alpine AS build
RUN CGO_ENABLED=0 go install github.com/micromdm/scep/v2/cmd/scepserver@v2.3.0
FROM alpine:3.22
RUN adduser -D -u 10002 scep && mkdir /depot && chown scep /depot
COPY --from=build /go/bin/scepserver /usr/bin/scepserver
COPY verify.sh /usr/bin/scep-verify
RUN chmod 755 /usr/bin/scep-verify
USER scep
EXPOSE 8080
ENTRYPOINT ["scepserver"]
