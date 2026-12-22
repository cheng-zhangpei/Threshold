package management

import (
	"Threshold/pkg/proto/pb"
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// 仅透传原始请求；不在控制面保存管理员凭据，不自动重试结果未知的写入。
// 设备与认证模式沿用网关自己的每设备版本；签发跨域令牌不是配置提交。
func forward[Req, Resp any](s *Apps, ctx context.Context, r *Req, call func(pb.SecurityProxyClient, context.Context, *Req, ...grpc.CallOption) (*Resp, error)) (*Resp, error) {
	c, err := s.leader(ctx)
	if err != nil {
		return nil, err
	}
	return call(c, ctx, r)
}

func (s *Apps) RegisterDevice(ctx context.Context, r *pb.RegisterDeviceRequest) (*pb.RegisterDeviceResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.RegisterDevice)
}

func (s *Apps) UnregisterDevice(ctx context.Context, r *pb.UnregisterDeviceRequest) (*pb.UnregisterDeviceResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.UnregisterDevice)
}

func (s *Apps) ListDevices(ctx context.Context, r *pb.ListDevicesRequest) (*pb.ListDevicesResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.ListDevices)
}

func (s *Apps) SetDeviceAuthMode(ctx context.Context, r *pb.SetDeviceAuthModeRequest) (*pb.SetDeviceAuthModeResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.SetDeviceAuthMode)
}

func (s *Apps) GetDeviceAuthMode(ctx context.Context, r *pb.GetDeviceAuthModeRequest) (*pb.GetDeviceAuthModeResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.GetDeviceAuthMode)
}

func (s *Apps) ListDeviceAuthModes(ctx context.Context, r *pb.ListDeviceAuthModesRequest) (*pb.ListDeviceAuthModesResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.ListDeviceAuthModes)
}

func (s *Apps) IssueCrossAppToken(ctx context.Context, r *pb.IssueCrossAppTokenRequest) (*pb.IssueCrossAppTokenResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.IssueCrossAppToken)
}

func (s *Apps) GetSecurityRuntimeStatus(ctx context.Context, r *pb.GetSecurityRuntimeStatusRequest) (*pb.GetSecurityRuntimeStatusResponse, error) {
	return forward(s, ctx, r, pb.SecurityProxyClient.GetSecurityRuntimeStatus)
}

// Agent、跨应用白名单等由完整 security_runtime 配置发布。禁止让远端读网关文件。
func (s *Apps) ReloadSecurityRuntime(ctx context.Context, r *pb.ReloadSecurityRuntimeRequest) (*pb.ReloadSecurityRuntimeResponse, error) {
	if len(r.GetConfigYaml()) == 0 || r.GetConfigPath() != "" || r.GetExpectedVersion() == 0 {
		return nil, status.Error(codes.InvalidArgument, "inline config_yaml and positive expected_version required; config_path forbidden")
	}
	c, e := s.writer(ctx, "")
	if e != nil {
		return nil, e
	}
	return c.ReloadSecurityRuntime(ctx, r)
}
