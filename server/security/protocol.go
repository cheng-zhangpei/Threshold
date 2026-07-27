package security

import "bytes"

// Protocol 协议类型
type Protocol int

const (
	ProtocolUnknown Protocol = 0
	ProtocolHTTP    Protocol = 1
)

// DetectProtocol 检测 Payload 的协议类型
func DetectProtocol(payload []byte) Protocol {
	if len(payload) == 0 {
		return ProtocolUnknown
	}

	// HTTP 方法前缀检测
	httpMethods := [][]byte{
		[]byte("GET "),
		[]byte("POST "),
		[]byte("PUT "),
		[]byte("DELETE "),
		[]byte("HEAD "),
		[]byte("OPTIONS "),
		[]byte("PATCH "),
		[]byte("CONNECT "),
		[]byte("TRACE "),
	}

	for _, method := range httpMethods {
		if bytes.HasPrefix(payload, method) {
			return ProtocolHTTP
		}
	}

	return ProtocolUnknown
}
