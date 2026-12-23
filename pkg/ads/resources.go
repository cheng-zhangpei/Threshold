// Package ads 定义 Threshold 在标准 Delta ADS 上的资源约定，不依赖控制面或客户端。
package ads

import (
	"strconv"
	"strings"
)

const (
	Endpoint = "type.googleapis.com/threshold.GatewayEndpoint"
	Load     = "type.googleapis.com/threshold.GatewayLoadSample"
	MaxNodes = 9
)

func Name(id uint64) string { return "gateway/" + strconv.FormatUint(id, 10) }

func ID(name string) (uint64, bool) {
	id, err := strconv.ParseUint(strings.TrimPrefix(name, "gateway/"), 10, 64)
	return id, err == nil && id != 0 && Name(id) == name
}
