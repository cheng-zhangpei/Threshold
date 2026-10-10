// clustercheck verifies an external kubeconfig without kubectl or a reconciler.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"Threshold/operator/internal/kubeaccess"
)

func main() {
	path := flag.String("kubeconfig", "", "explicit local kubeconfig path (required)")
	flag.Parse()
	cfg, err := kubeaccess.Load(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	client, err := kubeaccess.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := client.Probe(ctx)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, "cannot encode report")
		os.Exit(1)
	}
	for _, check := range r.Checks {
		if !check.OK {
			os.Exit(1)
		}
	}
}
