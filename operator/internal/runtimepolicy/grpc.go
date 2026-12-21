package runtimepolicy

import (
	"Threshold/operator/internal/lifecycle"
	pb "Threshold/pkg/proto/pb"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// GRPCConnector 本身不从 Kubernetes API 读取 Secret；成员协调者另行核验部署证书。
// 凭据以 Secret 卷或受保护本地文件提供，目录布局是 root/namespace/cluster/{ca.crt,token}。
// 每轮重新读取以支持 Token/CA 文件更新；不缓存过期 Token、不写入日志。
type GRPCConnector struct {
	Root    string
	Address func(*unstructured.Unstructured, int) string
}
type grpcSession struct {
	client pb.SecurityProxyClient
	conn   *grpc.ClientConn
	token  string
}

func (s *grpcSession) List(ctx context.Context) (*pb.ListAppsResponse, error) {
	return s.client.ListApps(ctx, &pb.ListAppsRequest{Token: s.token})
}
func (s *grpcSession) Upsert(ctx context.Context, v uint64, a *pb.AppResource) (*pb.AppMutationResponse, error) {
	return s.client.UpsertApp(ctx, &pb.UpsertAppRequest{Token: s.token, ExpectedVersion: v, App: a})
}
func (s *grpcSession) Delete(ctx context.Context, v uint64, id string) (*pb.AppMutationResponse, error) {
	return s.client.DeleteApp(ctx, &pb.DeleteAppRequest{Token: s.token, ExpectedVersion: v, Id: id})
}
func (s *grpcSession) Close() error { return s.conn.Close() }

func (g *GRPCConnector) Connect(ctx context.Context, cr *unstructured.Unstructured) (Session, error) {
	return g.connect(ctx, cr)
}
func (g *GRPCConnector) connect(ctx context.Context, cr *unstructured.Unstructured) (*grpcSession, error) {
	ns, name := cr.GetNamespace(), cr.GetName()
	if g.Root == "" || len(validation.IsDNS1123Label(ns)) != 0 || len(validation.IsDNS1123Label(name)) != 0 {
		return nil, fmt.Errorf("无效控制面凭据目录/集群名称")
	}
	dir := filepath.Join(g.Root, ns, name)
	ca, e := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if e != nil {
		return nil, fmt.Errorf("控制面 CA 文件不可读")
	}
	raw, e := os.ReadFile(filepath.Join(dir, "token"))
	if e != nil || len(raw) > 8192 || strings.TrimSpace(string(raw)) == "" {
		return nil, fmt.Errorf("控制面 Token 文件不可用")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("控制面 CA 无效")
	}
	config := &tls.Config{RootCAs: roots, ServerName: fmt.Sprintf("%s-client.%s.svc.cluster.local", name, ns), MinVersion: tls.VersionTLS12}
	// 直接逐 Pod 查询角色，而非让 Service 随机把写请求送进 follower。
	// 地址只能由部署名称派生；不接受 CR 中任意 endpoint，避免泄露管理员 Token。
	ids := []uint64{1, 2, 3}
	stored, _, err := unstructured.NestedStringSlice(cr.Object, "status", "membership", "ids")
	if err != nil {
		return nil, fmt.Errorf("invalid member layout")
	}
	if len(stored) > 0 {
		if len(stored) < 3 || len(stored) > 9 {
			return nil, fmt.Errorf("invalid member layout")
		}
		ids = make([]uint64, len(stored))
		for i, s := range stored {
			id, e := strconv.ParseUint(s, 10, 64)
			if e != nil || id == 0 {
				return nil, fmt.Errorf("invalid member ID")
			}
			ids[i] = id
		}
	}
	for i, id := range ids {
		addr := fmt.Sprintf("%s-%d.%s-peer.%s.svc.cluster.local:50051", name, i, name, ns)
		if g.Address != nil {
			addr = g.Address(cr, i)
		}
		conn, e := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(config.Clone())))
		if e != nil {
			continue
		}
		// GetStatus 不发送管理员 Token。只有通过 CA/服务端名称验证且声明自己是当前
		// Leader 的节点，才获得写会话；角色在其后变化时 RPC 会失败并交给队列重试。
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		status, e := pb.NewClusterControlClient(conn).GetStatus(probe, &pb.ClusterStatusRequest{})
		cancel()
		if e == nil && status.Enabled && status.Id == id && status.Leader == status.Id {
			return &grpcSession{pb.NewSecurityProxyClient(conn), conn, strings.TrimSpace(string(raw))}, nil
		}
		conn.Close()
	}
	return nil, fmt.Errorf("未发现可验证的当前 Leader；保留原策略并重试")
}

// 成员协调和 App 协调用同一个已验证 Leader 连接入口，复用现有控制面协议。
func (g *GRPCConnector) ConnectMembership(ctx context.Context, cr *unstructured.Unstructured) (lifecycle.Session, error) {
	s, e := g.connect(ctx, cr)
	if e != nil {
		return nil, e
	}
	return &membershipSession{s}, nil
}

type membershipSession struct{ *grpcSession }

func (s *membershipSession) View(ctx context.Context) (lifecycle.View, error) {
	v, e := pb.NewClusterControlClient(s.conn).GetMembership(ctx, &pb.ClusterMembershipRequest{Token: s.token})
	if e != nil {
		return lifecycle.View{}, e
	}
	if v.ConfVersion == nil {
		return lifecycle.View{}, fmt.Errorf("Leader does not support membership versions; upgrade Server before Operator")
	}
	out := lifecycle.View{Leader: v.Leader, Commit: v.Commit, Retired: v.RetiredIds, ConfVersion: v.GetConfVersion()}
	for _, m := range v.Members {
		out.Members = append(out.Members, lifecycle.Member{ID: m.Id, Learner: m.Learner, Match: m.MatchIndex, Endpoint: m.Endpoint})
	}
	return out, nil
}
func (s *membershipSession) Change(ctx context.Context, request, action string, id uint64, endpoint string, expected uint64) error {
	v, e := pb.NewClusterControlClient(s.conn).ChangeMember(ctx, &pb.ClusterMemberRequest{Token: s.token, RequestId: request, Action: action, MemberId: id, Endpoint: endpoint, ExpectedConfVersion: &expected})
	if e != nil {
		return e
	}
	if !v.Success {
		if v.Code == "conf_version_conflict" {
			// 正常竞争：结束旧决策，短间隔重入 Reconcile。下一轮重读 CR/K8S/Leader，
			// 不在此处换版本后重发同一计划，不修改声明式目标。
			return lifecycle.Pending{Stage: "membership version changed; refresh and replan"}
		}
		return fmt.Errorf("membership change rejected: %s", v.Reason)
	}
	return nil
}

func (s *membershipSession) Transfer(ctx context.Context, leader, target, expected uint64) error {
	reply, err := pb.NewClusterControlClient(s.conn).TransferLeader(ctx, &pb.ClusterTransferRequest{
		Token: s.token, ExpectedLeader: leader, TargetId: target, ExpectedConfVersion: &expected,
	})
	if err != nil {
		return err
	}
	if !reply.Accepted {
		return fmt.Errorf("leader transfer rejected: %s", reply.Reason)
	}
	return nil
}
