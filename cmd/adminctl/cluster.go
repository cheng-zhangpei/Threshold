package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	"Threshold/pkg/proto/pb"
	"github.com/google/uuid"
)

func cmdCluster(args []string) {
	if len(args) == 0 {
		log.Fatal("usage: adminctl cluster status|add-learner|promote|remove [-server host:port] [-id N] [-endpoint peer:port] [-request-id ID]")
	}
	action := args[0]
	fs := flag.NewFlagSet("cluster "+action, flag.ExitOnError)
	server := fs.String("server", "127.0.0.1:50051", "gateway gRPC endpoint")
	id := fs.Uint64("id", 0, "stable numeric peer ID")
	endpoint := fs.String("endpoint", "", "advertised peer host:port for add-learner")
	requestID := fs.String("request-id", "", "keep this ID when retrying a timed-out membership request")
	fs.Parse(args[1:])
	_, conn := connect(*server)
	defer conn.Close()
	client := pb.NewClusterControlClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if action == "status" {
		r, err := client.GetStatus(ctx, &pb.ClusterStatusRequest{})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("enabled=%t id=%d leader=%d term=%d commit=%d applied=%d (status is not a quorum proof)\n", r.Enabled, r.Id, r.Leader, r.Term, r.Commit, r.Applied)
		return
	}
	if action != "add-learner" && action != "promote" && action != "remove" {
		log.Fatal("invalid cluster action")
	}
	if *id == 0 {
		log.Fatal("-id is required")
	}
	if *requestID == "" {
		*requestID = uuid.NewString()
	}
	fmt.Printf("membership request_id=%s\n", *requestID)
	token := mustLoadToken()
	view, err := client.GetMembership(ctx, &pb.ClusterMembershipRequest{Token: token})
	if err != nil {
		log.Fatal(err)
	}
	// 读取与写入之间若有成员变化，服务端拒绝，不自动替管理员重做决策。
	if view.ConfVersion == nil {
		log.Fatal("Leader does not support membership versions; upgrade Server first")
	}
	r, err := client.ChangeMember(ctx, &pb.ClusterMemberRequest{Token: token, RequestId: *requestID, MemberId: *id, Action: action, Endpoint: *endpoint, ExpectedConfVersion: view.ConfVersion})
	if err != nil {
		log.Fatal(err)
	}
	if !r.Success {
		log.Fatal(r.Reason)
	}
	fmt.Printf("membership committed: index=%d\n", r.Index)
}
