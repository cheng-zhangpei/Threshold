# 构建上下文是仓库根目录；Dockerfile.dockerignore 仅放行模块与共享协议源码。
ARG GO_VERSION=1.25.10
FROM golang:${GO_VERSION}-bookworm AS build
WORKDIR /src/operator
COPY go.mod go.sum /src/
COPY pkg/proto/pb/ /src/pkg/proto/pb/
COPY operator/go.mod operator/go.sum ./
RUN go mod download
COPY operator/cmd/ ./cmd/
COPY operator/internal/ ./internal/
# main 是唯一进程入口；不把 Server、测试工具或 kubeconfig 打包进去。
# 静态构建使运行镜像不依赖 shell、动态库和编译器。
RUN CGO_ENABLED=0 go build -trimpath -o /out/threshold-operator ./cmd/operator

FROM scratch AS runtime
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/threshold-operator /usr/local/bin/threshold-operator
USER 10001:10001
WORKDIR /
STOPSIGNAL SIGTERM
# 不内置 namespace、写入开关或管理员身份。由 Deployment 显式提供参数，
# 集群内凭据由 ServiceAccount 挂载；省略参数会失败，而不是偷偷启用写入。
ENTRYPOINT ["/usr/local/bin/threshold-operator"]
