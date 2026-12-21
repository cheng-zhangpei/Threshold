// Package management 只转发明确开放的业务配置段。没有通用 Propose 接口，
// 不注册 ClusterControl，也不接受来自客户端的管理目标地址。
package management

import (
	"Threshold/pkg/proto/pb"
	"context"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"time"
)

// Apps 复用 adminctl 的四个 RPC，其他 SecurityProxy 方法保持 Unimplemented。
// Peers 是部署者配置的可信管理端点，不从面向客户端的业务快照推导。
type Apps struct {
	pb.UnimplementedSecurityProxyServer
	Peers []grpc.ClientConnInterface
}

// 探测角色时不发送管理员 Token。发生切主或响应丢失时不自动重放写操作；
// 调用方重新读取版本再决策。最终权限、CAS 和 Raft 提交仍由网关处理。
func (s *Apps) leader(ctx context.Context) (pb.SecurityProxyClient, error) {
	for _, peer := range s.Peers {
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		v, e := pb.NewClusterControlClient(peer).GetStatus(probe, &pb.ClusterStatusRequest{})
		cancel()
		if e == nil && v.Enabled && v.Id != 0 && v.Id == v.Leader {
			return pb.NewSecurityProxyClient(peer), nil
		}
	}
	return nil, status.Error(codes.Unavailable, "no verified Raft leader")
}

func (s *Apps) ListApps(ctx context.Context, r *pb.ListAppsRequest) (*pb.ListAppsResponse, error) {
	c, e := s.leader(ctx)
	if e != nil {
		return nil, e
	}
	return c.ListApps(ctx, r)
}
func (s *Apps) GetApp(ctx context.Context, r *pb.GetAppRequest) (*pb.GetAppResponse, error) {
	c, e := s.leader(ctx)
	if e != nil {
		return nil, e
	}
	return c.GetApp(ctx, r)
}
func (s *Apps) UpsertApp(ctx context.Context, r *pb.UpsertAppRequest) (*pb.AppMutationResponse, error) {
	if r.GetExpectedVersion() == 0 || r.GetApp().GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "app and expected_version required")
	}
	c, e := s.leader(ctx)
	if e != nil {
		return nil, e
	}
	return c.UpsertApp(ctx, r)
}
func (s *Apps) DeleteApp(ctx context.Context, r *pb.DeleteAppRequest) (*pb.AppMutationResponse, error) {
	if r.GetExpectedVersion() == 0 || r.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "id and expected_version required")
	}
	c, e := s.leader(ctx)
	if e != nil {
		return nil, e
	}
	return c.DeleteApp(ctx, r)
}
