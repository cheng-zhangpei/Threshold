# Build from the repository root. No local data, keys or binaries enter context.
ARG GO_VERSION=1.25.10
FROM golang:${GO_VERSION}-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY pkg/ ./pkg/
COPY server/ ./server/
RUN CGO_ENABLED=0 go build -trimpath -o /out/threshold-server ./cmd/server \
    && CGO_ENABLED=0 go build -trimpath -o /out/adminctl ./cmd/adminctl \
    && mkdir -p /out/work/data /out/work/log

# Static Go binaries need neither a shell nor a compiler in the runtime image.
FROM scratch AS runtime
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/threshold-server /usr/local/bin/threshold-server
COPY --from=build /out/adminctl /usr/local/bin/adminctl
COPY --from=build --chown=10001:10001 /out/work/ /var/lib/threshold/
COPY config/server_raft.example.yaml /usr/share/threshold/server_raft.example.yaml
USER 10001:10001
WORKDIR /var/lib/threshold
# Ports are documentation, not publication or authorization.
EXPOSE 50051 8443 7001 7002
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/threshold-server"]
# A deployment must supply its own complete config and read-only certificates.
CMD ["-config", "/etc/threshold/server.yaml"]
