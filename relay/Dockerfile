# Browsarr relay: one static binary in an empty image.
FROM golang:1.25@sha256:699337d620559a59b4a2bb298ad59611e535d2ee755a34cf2d2a98f37578dc80 AS build
# The tests run as part of the build. The release workflow runs them in its own step first and passes
# RUN_TESTS=0 here, because it builds the arm64 image under emulation where timing tests are unreliable.
ARG RUN_TESTS=1
WORKDIR /src
COPY . .
# vendored sources only (no network), no cgo, no local paths in the binary: the same commit gives the same file
RUN if [ "$RUN_TESTS" = "1" ]; then CGO_ENABLED=0 go test -mod=vendor ./...; fi \
 && CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags="-s -w -buildid=" -o /out/browsarr ./cmd/relay \
 && mkdir -p /out/data /out/run && chmod 700 /out/data /out/run

FROM scratch
COPY --from=build /out/browsarr /browsarr
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build --chown=65532:65532 /out/run /run/browsarr-relay
USER 65532:65532
EXPOSE 8443
VOLUME /data
ENTRYPOINT ["/browsarr"]
CMD ["serve"]
