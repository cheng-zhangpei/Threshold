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

// Apps 只实现明确允许的管理 RPC；不代理数据流、管理员初始化或任意文件重载。
// Peers 是部署者配置的可信管理端点，不从面向客户端的业务快照推导。
type Apps struct {
	pb.UnimplementedSecurityProxyServer
	Peers []grpc.ClientConnInterface
	// 动态模式只允许已发布的 voter，必须同时匹配预设 DNS 和 Raft 身份。
	// 空结果不回退静态列表，避免把令牌交给已退役或同序号重建的进程。
	Current func() []Member
	// 写入前查询 CR 归属；空 ID 仅用于检查整份 Runtime 替换。
	CheckOwnership func(context.Context, string) error
}

type Member struct {
	ID   uint64
	Conn grpc.ClientConnInterface
}

func (s *Apps) writer(ctx context.Context, id string) (pb.SecurityProxyClient, error) {
	if s.CheckOwnership == nil {
		return nil, status.Error(codes.FailedPrecondition, "missing App ownership check")
	}
	c, err := s.leader(ctx)
	if err != nil {
		return nil, err
	}
	// 先发现 Leader 再读 CR，缩短检查到提交的间隔。跨系统并非原子事务。
	if err := s.CheckOwnership(ctx, id); err != nil {
		return nil, err
	}
	return c, nil
}

// 探测角色时不发送管理员 Token。发生切主或响应丢失时不自动重放写操作；
// 调用方重新读取版本再决策。最终权限、CAS 和 Raft 提交仍由网关处理。
func (s *Apps) leader(ctx context.Context) (pb.SecurityProxyClient, error) {
	var peers []Member
	if s.Current != nil {
		peers = s.Current()
	} else {
		for _, p := range s.Peers {
			peers = append(peers, Member{Conn: p})
		}
	}
	for _, member := range peers {
		peer := member.Conn
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		v, e := pb.NewClusterControlClient(peer).GetStatus(probe, &pb.ClusterStatusRequest{})
		cancel()
		if e == nil && v.Enabled && v.Id != 0 && v.Id == v.Leader && (s.Current == nil || v.Id == member.ID) {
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
	c, e := s.writer(ctx, r.GetApp().GetId())
	if e != nil {
		return nil, e
	}
	return c.UpsertApp(ctx, r)
}
func (s *Apps) DeleteApp(ctx context.Context, r *pb.DeleteAppRequest) (*pb.AppMutationResponse, error) {
	if r.GetExpectedVersion() == 0 || r.GetId() == "" {
		return nil, status.Error(codes.InvalidArgument, "id and expected_version required")
	}
	c, e := s.writer(ctx, r.GetId())
	if e != nil {
		return nil, e
	}
	return c.DeleteApp(ctx, r)
}
