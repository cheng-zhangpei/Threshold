// sage-benchmark-summary 聚合统一实验 Runner 生成的原始 JSON 为 CSV 与摘要 JSON。
package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
)

type measurement struct {
	Mode           string  `json:"mode"`
	Profile        string  `json:"profile"`
	DomainCount    int     `json:"domain_count"`
	Concurrency    int     `json:"concurrency"`
	Repeat         int     `json:"repeat"`
	Requests       int     `json:"requests"`
	Succeeded      int64   `json:"succeeded"`
	Denied         int64   `json:"denied"`
	StateConflicts int64   `json:"state_conflicts"`
	Errors         int64   `json:"errors"`
	DurationMS     float64 `json:"duration_ms"`
	ThroughputRPS  float64 `json:"throughput_rps"`
	GoodputRPS     float64 `json:"goodput_rps"`
	P50MS          float64 `json:"p50_ms"`
	P95MS          float64 `json:"p95_ms"`
	P99MS          float64 `json:"p99_ms"`
}
type rawReport struct {
	Measurements []measurement `json:"measurements"`
}
type summary struct {
	Mode              string  `json:"mode"`
	Profile           string  `json:"profile"`
	DomainCount       int     `json:"domain_count"`
	Concurrency       int     `json:"concurrency"`
	Repeats           int     `json:"repeats"`
	MeanRPS           float64 `json:"mean_rps"`
	StdRPS            float64 `json:"std_rps"`
	MeanGoodputRPS    float64 `json:"mean_goodput_rps"`
	MeanP50MS         float64 `json:"mean_p50_ms"`
	MeanP95MS         float64 `json:"mean_p95_ms"`
	MeanP99MS         float64 `json:"mean_p99_ms"`
	SuccessRate       float64 `json:"success_rate"`
	DenyRate          float64 `json:"deny_rate"`
	StateConflictRate float64 `json:"state_conflict_rate"`
	ErrorRate         float64 `json:"error_rate"`
}

func main() {
	var input, csvOutput, jsonOutput string
	flag.StringVar(&input, "input", "", "原始 benchmark JSON")
	flag.StringVar(&csvOutput, "csv", "", "汇总 CSV 路径")
	flag.StringVar(&jsonOutput, "json", "", "汇总 JSON 路径")
	flag.Parse()
	if input == "" {
		fatal(fmt.Errorf("-input is required"))
	}
	if csvOutput == "" {
		csvOutput = filepath.Join("experiments", "sage_threshold", "summary", "benchmark_summary.csv")
	}
	if jsonOutput == "" {
		jsonOutput = filepath.Join("experiments", "sage_threshold", "summary", "benchmark_summary.json")
	}
	data, err := os.ReadFile(input)
	if err != nil {
		fatal(err)
	}
	var raw rawReport
	if err := json.Unmarshal(data, &raw); err != nil {
		fatal(err)
	}
	groups := map[string][]measurement{}
	for _, item := range raw.Measurements {
		key := fmt.Sprintf("%s\x00%s\x00%d\x00%d", item.Mode, item.Profile, item.DomainCount, item.Concurrency)
		groups[key] = append(groups[key], item)
	}
	items := make([]summary, 0, len(groups))
	for _, values := range groups {
		items = append(items, aggregate(values))
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Mode != items[j].Mode {
			return items[i].Mode < items[j].Mode
		}
		if items[i].Profile != items[j].Profile {
			return items[i].Profile < items[j].Profile
		}
		if items[i].DomainCount != items[j].DomainCount {
			return items[i].DomainCount < items[j].DomainCount
		}
		return items[i].Concurrency < items[j].Concurrency
	})
	if err := os.MkdirAll(filepath.Dir(csvOutput), 0755); err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(jsonOutput), 0755); err != nil {
		fatal(err)
	}
	file, err := os.Create(csvOutput)
	if err != nil {
		fatal(err)
	}
	writer := csv.NewWriter(file)
	_ = writer.Write([]string{"mode", "profile", "domain_count", "concurrency", "repeats", "mean_rps", "std_rps", "mean_goodput_rps", "mean_p50_ms", "mean_p95_ms", "mean_p99_ms", "success_rate", "deny_rate", "state_conflict_rate", "error_rate"})
	for _, item := range items {
		_ = writer.Write([]string{item.Mode, item.Profile, strconv.Itoa(item.DomainCount), strconv.Itoa(item.Concurrency), strconv.Itoa(item.Repeats), f(item.MeanRPS), f(item.StdRPS), f(item.MeanGoodputRPS), f(item.MeanP50MS), f(item.MeanP95MS), f(item.MeanP99MS), f(item.SuccessRate), f(item.DenyRate), f(item.StateConflictRate), f(item.ErrorRate)})
	}
	writer.Flush()
	_ = file.Close()
	if err := writer.Error(); err != nil {
		fatal(err)
	}
	encoded, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(jsonOutput, append(encoded, '\n'), 0644); err != nil {
		fatal(err)
	}
	fmt.Printf("已汇总 %d 个配置：\n  CSV: %s\n  JSON: %s\n", len(items), csvOutput, jsonOutput)
}
func aggregate(values []measurement) summary {
	result := summary{Mode: values[0].Mode, Profile: values[0].Profile, DomainCount: values[0].DomainCount, Concurrency: values[0].Concurrency, Repeats: len(values)}
	var rps, goodput, p50, p95, p99, success, deny, conflicts, errors, total float64
	for _, item := range values {
		rps += item.ThroughputRPS
		goodput += item.GoodputRPS
		p50 += item.P50MS
		p95 += item.P95MS
		p99 += item.P99MS
		success += float64(item.Succeeded)
		deny += float64(item.Denied)
		conflicts += float64(item.StateConflicts)
		errors += float64(item.Errors)
		total += float64(item.Requests)
	}
	result.MeanRPS = rps / float64(len(values))
	result.MeanGoodputRPS = goodput / float64(len(values))
	result.MeanP50MS = p50 / float64(len(values))
	result.MeanP95MS = p95 / float64(len(values))
	result.MeanP99MS = p99 / float64(len(values))
	result.SuccessRate = success / total
	result.DenyRate = deny / total
	result.StateConflictRate = conflicts / total
	result.ErrorRate = errors / total
	for _, item := range values {
		result.StdRPS += math.Pow(item.ThroughputRPS-result.MeanRPS, 2)
	}
	result.StdRPS = math.Sqrt(result.StdRPS / float64(len(values)))
	return result
}
func f(value float64) string { return strconv.FormatFloat(value, 'f', 6, 64) }
func fatal(err error)        { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
