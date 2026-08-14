package admin

import (
	"os"
	"path/filepath"
	"testing"

	"Threshold/pkg/storage"
)

func setupAdminStore(t *testing.T) (*Store, func()) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	store, err := storage.NewBoltStore(dbPath)
	if err != nil {
		t.Fatalf("NewBoltStore: %v", err)
	}
	adminStore, err := NewStore(store)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cleanup := func() {
		store.Close()
		os.RemoveAll(dir)
	}
	return adminStore, cleanup
}

func TestAdmin_HasAdmin_BeforeInit(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if s.HasAdmin() {
		t.Error("expected no admin before init")
	}
}

func TestAdmin_InitAdmin_Success(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	err := s.InitAdmin("admin", "password123")
	if err != nil {
		t.Fatalf("InitAdmin: %v", err)
	}

	if !s.HasAdmin() {
		t.Error("expected HasAdmin=true after init")
	}
}

func TestAdmin_InitAdmin_TwiceFails(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if err := s.InitAdmin("admin", "password123"); err != nil {
		t.Fatalf("first InitAdmin: %v", err)
	}

	err := s.InitAdmin("admin2", "password456")
	if err == nil {
		t.Fatal("expected error on second init")
	}
}

func TestAdmin_Verify_Success(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if err := s.InitAdmin("admin", "password123"); err != nil {
		t.Fatalf("InitAdmin: %v", err)
	}

	if err := s.Verify("admin", "password123"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestAdmin_Verify_WrongPassword(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if err := s.InitAdmin("admin", "password123"); err != nil {
		t.Fatalf("InitAdmin: %v", err)
	}

	err := s.Verify("admin", "wrongpassword")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
}

func TestAdmin_Verify_WrongUsername(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if err := s.InitAdmin("admin", "password123"); err != nil {
		t.Fatalf("InitAdmin: %v", err)
	}

	err := s.Verify("nobody", "password123")
	if err == nil {
		t.Fatal("expected error for wrong username")
	}
}

func TestAdmin_Verify_BeforeInit(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	err := s.Verify("admin", "password123")
	if err == nil {
		t.Fatal("expected error before init")
	}
}

func TestDeviceAuthModeRoundTripAndList(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if err := s.SetDeviceAuthMode("device-1", "dynamic_key"); err != nil {
		t.Fatal(err)
	}
	if got := s.GetDeviceAuthMode("device-1"); got != "dynamic_key" {
		t.Fatalf("mode=%q, want dynamic_key", got)
	}
	records := s.ListDeviceAuthModes()
	if len(records) != 1 || records[0].UUID != "device-1" || records[0].AuthMode != "dynamic_key" {
		t.Fatalf("unexpected records: %+v", records)
	}
}

func TestDeviceAuthModeRejectsInvalidInput(t *testing.T) {
	s, cleanup := setupAdminStore(t)
	defer cleanup()

	if err := s.SetDeviceAuthMode("", "mtls"); err == nil {
		t.Fatal("empty UUID was accepted")
	}
	if err := s.SetDeviceAuthMode("device-1", "plaintext"); err == nil {
		t.Fatal("unknown auth mode was accepted")
	}
}

func TestParseAuthModeFailsClosed(t *testing.T) {
	for _, data := range [][]byte{
		[]byte(`not-json`),
		[]byte(`{"uuid":"device-1"}`),
		[]byte(`{"uuid":"device-1","auth_mode":"plaintext"}`),
	} {
		if got := parseAuthMode(data); got != "" {
			t.Fatalf("parseAuthMode(%q)=%q", data, got)
		}
	}
	if got := parseAuthMode([]byte(`{"uuid":"device-1","auth_mode":"mtls"}`)); got != "mtls" {
		t.Fatalf("valid mode=%q", got)
	}
}
