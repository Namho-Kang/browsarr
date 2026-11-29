# Browsarr relay: one static binary in an empty image.
FROM golang:1.25 AS build
WORKDIR /src
COPY . .
# vendored sources only (no network), no cgo, no local paths in the binary: the same commit gives the same file
RUN CGO_ENABLED=0 go test -mod=vendor ./... \
 && CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="-s -w -buildid=" -o /out/relay ./cmd/relay \
 && mkdir -p /out/data /out/run && chmod 700 /out/data /out/run

FROM scratch
COPY --from=build /out/relay /relay
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/run /run/browsarr-relay
USER 65532:65532
EXPOSE 8443
VOLUME /data
ENTRYPOINT ["/relay"]
CMD ["serve"]
