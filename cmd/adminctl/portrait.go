package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	pb "Threshold/pkg/proto/pb"
)

// Portrait control reuses the existing TLS connection and administrator token.
// Clearing requires an explicit observed generation so concurrent decisions
// cannot be silently overwritten by a stale command.
func cmdPortrait(args []string) {
	if len(args) == 0 || (args[0] != "list" && args[0] != "clear") {
		log.Fatal("usage: adminctl portrait list|clear [-server addr] [-scope device|user -subject id -generation N]")
	}
	fs := flag.NewFlagSet("portrait", flag.ExitOnError)
	server := fs.String("server", "127.0.0.1:50051", "server address")
	scope := fs.String("scope", "device", "device or user")
	subject := fs.String("subject", "", "subject identifier")
	generation := fs.Uint64("generation", 0, "generation from portrait list")
	fs.Parse(args[1:])
	_, conn := connect(*server)
	defer conn.Close()
	client := pb.NewPortraitControlClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if args[0] == "clear" {
		result, err := client.ClearPosture(ctx, &pb.PortraitClearRequest{Token: mustLoadToken(), Scope: *scope, Subject: *subject, ExpectedGeneration: *generation})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("cleared scope=%s subject=%s generation=%d\n", result.Scope, result.Subject, result.Generation)
		return
	}
	result, err := client.ListPostures(ctx, &pb.PortraitListRequest{Token: mustLoadToken()})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("accepted=%d processed=%d overflow=%d failures=%d queued=%d max_queue_lag_ms=%d\n", result.Accepted, result.Processed, result.Overflow, result.Failures, result.QueueDepth, result.MaxQueueLagMs)
	for _, p := range result.Postures {
		fmt.Printf("scope=%s subject=%s blocked=%t generation=%d rule=%s expires=%s reason=%s\n", p.Scope, p.Subject, p.Blocked, p.Generation, p.RuleId, time.UnixMilli(p.ExpiresAtMs).Format(time.RFC3339), p.Reason)
	}
}
