package security

import (
	"bytes"
	"testing"
)

// ============================================================
// Detect 测试
// ============================================================

func TestHTTPAdapter_Detect_HTTPMethods(t *testing.T) {
	a := &HTTPAdapter{}

	methods := []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "}
	for _, m := range methods {
		payload := []byte(m + "/ HTTP/1.1\r\n")
		if !a.Detect(payload) {
			t.Errorf("Detect should recognize %q as HTTP", m)
		}
	}
}

func TestHTTPAdapter_Detect_NonHTTP(t *testing.T) {
	a := &HTTPAdapter{}

	payloads := [][]byte{
		{0x54, 0x48, 0x01}, // Threshold handshake magic
		[]byte("HELLO world"),
		{0x00, 0x01, 0x02},
		{},
	}
	for _, p := range payloads {
		if a.Detect(p) {
			t.Errorf("Detect should not recognize %q as HTTP", p)
		}
	}
}

func TestGenericAdapter_Detect_AlwaysTrue(t *testing.T) {
	a := &GenericAdapter{}
	if !a.Detect(nil) {
		t.Error("generic adapter should always detect")
	}
	if !a.Detect([]byte("anything")) {
		t.Error("generic adapter should always detect")
	}
}

func TestAdapter_Names(t *testing.T) {
	http := &HTTPAdapter{}
	generic := &GenericAdapter{}

	if http.Name() != "http" {
		t.Errorf("http name = %q", http.Name())
	}
	if generic.Name() != "generic" {
		t.Errorf("generic name = %q", generic.Name())
	}
}

// ============================================================
// parseHTTP 测试
// ============================================================

func TestParseHTTP_GET(t *testing.T) {
	raw := []byte("GET /api/vms?status=running HTTP/1.1\r\nHost: app-a.example.com\r\nUser-Agent: curl/7.68\r\nAccept: */*\r\n\r\n")

	parsed, err := parseHTTP(raw)
	if err != nil {
		t.Fatalf("parseHTTP: %v", err)
	}

	if parsed.Method != "GET" {
		t.Errorf("method = %q, want GET", parsed.Method)
	}
	if parsed.Path != "/api/vms" {
		t.Errorf("path = %q, want /api/vms", parsed.Path)
	}
	if parsed.Host != "app-a.example.com" {
		t.Errorf("host = %q, want app-a.example.com", parsed.Host)
	}
	if parsed.Headers["User-Agent"] != "curl/7.68" {
		t.Errorf("User-Agent = %q", parsed.Headers["User-Agent"])
	}
	if len(parsed.Body) != 0 {
		t.Errorf("body should be empty for GET, got %d bytes", len(parsed.Body))
	}
}

func TestParseHTTP_POST_WithBody(t *testing.T) {
	body := `{"name":"test"}`
	raw := []byte("POST /api/vms HTTP/1.1\r\nHost: app-a.example.com\r\nContent-Type: application/json\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body)

	parsed, err := parseHTTP(raw)
	if err != nil {
		t.Fatalf("parseHTTP: %v", err)
	}

	if parsed.Method != "POST" {
		t.Errorf("method = %q", parsed.Method)
	}
	if parsed.Path != "/api/vms" {
		t.Errorf("path = %q", parsed.Path)
	}
	if string(parsed.Body) != body {
		t.Errorf("body = %q, want %q", parsed.Body, body)
	}
	if parsed.Headers["Content-Type"] != "application/json" {
		t.Errorf("Content-Type = %q", parsed.Headers["Content-Type"])
	}
}

func TestParseHTTP_Invalid(t *testing.T) {
	_, err := parseHTTP([]byte("not http at all"))
	if err == nil {
		t.Error("invalid HTTP should return error")
	}
}

func TestParseHTTP_Empty(t *testing.T) {
	_, err := parseHTTP([]byte{})
	if err == nil {
		t.Error("empty payload should return error")
	}
}

// ============================================================
// encodeHTTP 测试
// ============================================================

func TestEncodeHTTP_GET(t *testing.T) {
	headers := map[string]string{"Accept": "*/*"}
	encoded := encodeHTTP("GET", "/api/vms", "app-a.example.com", headers, nil)

	if !bytes.HasPrefix(encoded, []byte("GET /api/vms HTTP/1.1\r\n")) {
		t.Error("should start with request line")
	}
	if !bytes.Contains(encoded, []byte("Host: app-a.example.com\r\n")) {
		t.Error("should contain Host header")
	}
	if !bytes.Contains(encoded, []byte("Content-Length: 0\r\n")) {
		t.Error("should contain Content-Length: 0")
	}
	if !bytes.Contains(encoded, []byte("Accept: */*\r\n")) {
		t.Error("should contain Accept header")
	}
}

func TestEncodeHTTP_POST_WithBody(t *testing.T) {
	body := []byte(`{"key":"value"}`)
	headers := map[string]string{"Content-Type": "application/json"}
	encoded := encodeHTTP("POST", "/api/data", "example.com", headers, body)

	if !bytes.Contains(encoded, []byte("POST /api/data HTTP/1.1\r\n")) {
		t.Error("should start with POST request line")
	}
	if !bytes.Contains(encoded, body) {
		t.Error("should contain body")
	}
	if !bytes.HasSuffix(encoded, body) {
		t.Error("should end with body")
	}
}

// ============================================================
// splitHTTPResponse 测试
// ============================================================

func TestSplitHTTPResponse_200OK(t *testing.T) {
	resp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"status\":\"ok\"}")

	headers, body := splitHTTPResponse(resp)

	if headers["Content-Type"] != "application/json" {
		t.Errorf("Content-Type = %q", headers["Content-Type"])
	}
	if string(body) != `{"status":"ok"}` {
		t.Errorf("body = %q", body)
	}
}

func TestSplitHTTPResponse_NoHeaders(t *testing.T) {
	resp := []byte("HTTP/1.1 200 OK\r\n\r\nhello")

	headers, body := splitHTTPResponse(resp)

	if len(headers) != 0 {
		t.Errorf("should have 0 headers, got %d", len(headers))
	}
	if string(body) != "hello" {
		t.Errorf("body = %q", body)
	}
}

func TestSplitHTTPResponse_NoSeparator(t *testing.T) {
	resp := []byte("incomplete response")

	headers, body := splitHTTPResponse(resp)

	if len(headers) != 0 {
		t.Error("no separator should return empty headers")
	}
	if !bytes.Equal(body, resp) {
		t.Error("no separator should return full resp as body")
	}
}

// ============================================================
// 辅助
// ============================================================

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
