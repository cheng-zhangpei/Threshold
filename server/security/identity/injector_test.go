package identity

import "testing"

// ============================================================
// NewInjector
// ============================================================

func TestNewInjector_Default(t *testing.T) {
	in := NewInjector(nil)
	if in.HeaderName() != "X-App-ID" {
		t.Errorf("default header = %q, want X-App-ID", in.HeaderName())
	}
}

func TestNewInjector_CustomHeader(t *testing.T) {
	in := NewInjector(&Config{Header: "X-Custom-ID"})
	if in.HeaderName() != "X-Custom-ID" {
		t.Errorf("header = %q, want X-Custom-ID", in.HeaderName())
	}
}

func TestNewInjector_EmptyHeader_Fallback(t *testing.T) {
	in := NewInjector(&Config{Header: ""})
	if in.HeaderName() != "X-App-ID" {
		t.Errorf("empty header should fallback, got %q", in.HeaderName())
	}
}

// ============================================================
// Inject — 核心安全策略：永远 strip + 永远注入
// ============================================================

func TestInject_Basic(t *testing.T) {
	in := NewInjector(nil)

	headers := map[string]string{"Content-Type": "application/json"}
	result := in.Inject(headers, "app-a")

	if result["X-App-ID"] != "app-a" {
		t.Errorf("X-App-ID = %q, want app-a", result["X-App-ID"])
	}
	if result["Content-Type"] != "application/json" {
		t.Error("other headers should be preserved")
	}
}

func TestInject_AlwaysStripClientValue(t *testing.T) {
	in := NewInjector(nil)

	// 客户端伪造 X-App-ID —— 必须被丢弃
	headers := map[string]string{
		"X-App-ID":   "evil-app",
		"User-Agent": "curl",
	}
	result := in.Inject(headers, "app-a")

	if result["X-App-ID"] != "app-a" {
		t.Errorf("should strip client value, got %q", result["X-App-ID"])
	}
	if result["User-Agent"] != "curl" {
		t.Error("other headers should be preserved")
	}
}

func TestInject_AlwaysStripClientValueCaseInsensitive(t *testing.T) {
	in := NewInjector(&Config{Header: "X-App-ID"})
	result := in.Inject(map[string]string{
		"X-App-Id": "forged-canonical-form",
		"x-app-id": "forged-lowercase",
	}, "trusted-app")
	if len(result) != 1 || result["X-App-ID"] != "trusted-app" {
		t.Fatalf("spoofed identity headers survived: %#v", result)
	}
}

func TestInject_EmptyAppID_OnlyStrip(t *testing.T) {
	in := NewInjector(nil)

	headers := map[string]string{"X-App-ID": "evil"}
	result := in.Inject(headers, "")

	if _, ok := result["X-App-ID"]; ok {
		t.Error("empty appID should not inject, only strip")
	}
}

func TestInject_NilHeaders(t *testing.T) {
	in := NewInjector(nil)
	result := in.Inject(nil, "app-a")
	if result["X-App-ID"] != "app-a" {
		t.Error("should inject into nil headers")
	}
}

func TestInject_DoesNotMutateOriginal(t *testing.T) {
	in := NewInjector(nil)

	original := map[string]string{"X-App-ID": "evil", "A": "1"}
	result := in.Inject(original, "app-a")

	if original["X-App-ID"] != "evil" {
		t.Error("original map should not be mutated")
	}
	if result["X-App-ID"] != "app-a" {
		t.Error("result should have injected value")
	}
}

func TestInject_PreservesAllOtherHeaders(t *testing.T) {
	in := NewInjector(nil)

	headers := map[string]string{
		"A":            "1",
		"B":            "2",
		"C":            "3",
		"X-App-ID":     "evil",
		"Content-Type": "text/plain",
	}
	result := in.Inject(headers, "app-x")

	// A, B, C, Content-Type, X-App-ID(injected) = 5
	if len(result) != 5 {
		t.Errorf("result has %d keys, want 5", len(result))
	}
	if result["X-App-ID"] != "app-x" {
		t.Error("injected value should be app-x")
	}
}

func TestInject_CustomHeader_StripAndInject(t *testing.T) {
	in := NewInjector(&Config{Header: "X-Tenant-ID"})

	headers := map[string]string{"X-Tenant-ID": "client-val"}
	result := in.Inject(headers, "tenant-abc")

	if result["X-Tenant-ID"] != "tenant-abc" {
		t.Errorf("custom header: got %q, want tenant-abc", result["X-Tenant-ID"])
	}
}

// ============================================================
// Reload
// ============================================================

func TestReload(t *testing.T) {
	in := NewInjector(nil)
	in.Reload(&Config{Header: "X-New-ID"})
	if in.HeaderName() != "X-New-ID" {
		t.Errorf("after reload: %q", in.HeaderName())
	}
}

func TestReload_Nil(t *testing.T) {
	in := NewInjector(nil)
	in.Reload(nil)
	if in.HeaderName() != "X-App-ID" {
		t.Error("nil reload should not change")
	}
}

func TestReload_EmptyHeader_KeepsOld(t *testing.T) {
	in := NewInjector(nil)
	in.Reload(&Config{Header: ""})
	if in.HeaderName() != "X-App-ID" {
		t.Error("empty header on reload should keep old")
	}
}
