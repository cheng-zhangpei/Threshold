package admin

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"Threshold/pkg/storage"

	"golang.org/x/crypto/bcrypt"
)

const adminBucket = "admin_credentials"

type Store struct {
	store storage.Store
}

func NewStore(store storage.Store) (*Store, error) {
	return &Store{store: store}, nil
}

// GeneratePasscode 生成一次性口令，写入文件
// 服务端首次启动且无管理员时调用
func GeneratePasscode(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}

	// 生成 32 字节随机口令
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	passcode := hex.EncodeToString(b)

	path := filepath.Join(dir, "admin_passcode.txt")
	if err := os.WriteFile(path, []byte(passcode), 0600); err != nil {
		return "", err
	}

	return passcode, nil
}

// ValidatePasscode 验证口令，成功后删除文件（一次性）
func ValidatePasscode(dir, passcode string) error {
	path := filepath.Join(dir, "admin_passcode.txt")

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("passcode file not found (server may already be initialized)")
	}

	stored := string(data)
	if stored != passcode {
		return fmt.Errorf("invalid passcode")
	}

	// 验证成功，删除口令文件
	os.Remove(path)
	return nil
}
func (s *Store) HasAdmin() bool {
	var exists bool
	s.store.View(func(tx storage.Tx) error {
		v, err := tx.Get(adminBucket, []byte("admin"))
		if err != nil {
			return err
		}
		exists = v != nil
		return nil
	})
	return exists
}

func (s *Store) InitAdmin(username, password string) error {
	if s.HasAdmin() {
		return fmt.Errorf("admin already initialized")
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	return s.store.Update(func(tx storage.Tx) error {
		if err := tx.Put(adminBucket, []byte("admin"), []byte(username)); err != nil {
			return err
		}
		if err := tx.Put(adminBucket, []byte("admin:"+username+":hash"), hash); err != nil {
			return err
		}
		return tx.Put(adminBucket, []byte("admin:"+username+":created"), []byte(
			time.Now().Format(time.RFC3339),
		))
	})
}

func (s *Store) Verify(username, password string) error {
	var storedHash []byte
	err := s.store.View(func(tx storage.Tx) error {
		storedUsername, err := tx.Get(adminBucket, []byte("admin"))
		if err != nil {
			return err
		}
		if storedUsername == nil {
			return fmt.Errorf("admin not initialized")
		}
		if string(storedUsername) != username {
			return fmt.Errorf("invalid username")
		}
		hash, err := tx.Get(adminBucket, []byte("admin:"+username+":hash"))
		if err != nil {
			return err
		}
		storedHash = hash
		return nil
	})
	if err != nil {
		return err
	}
	if storedHash == nil {
		return fmt.Errorf("admin credentials not found")
	}
	return bcrypt.CompareHashAndPassword(storedHash, []byte(password))
}

// ============================================================
// 设备认证模式管理
// ============================================================

const deviceAuthBucket = "device_auth"

// DeviceAuthRecord 设备认证模式记录
type DeviceAuthRecord struct {
	UUID     string `json:"uuid"`
	AuthMode string `json:"auth_mode"` // "mtls" 或 "dynamic_key"
}

// SetDeviceAuthMode 设置设备的认证模式
func (s *Store) SetDeviceAuthMode(uuid string, authMode string) error {
	if uuid == "" {
		return fmt.Errorf("device uuid is empty")
	}
	if authMode != "mtls" && authMode != "dynamic_key" {
		return fmt.Errorf("invalid auth mode %q (must be 'mtls' or 'dynamic_key')", authMode)
	}
	record := DeviceAuthRecord{
		UUID:     uuid,
		AuthMode: authMode,
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("marshal device auth record: %w", err)
	}
	return s.store.Update(func(tx storage.Tx) error {
		return tx.Put(deviceAuthBucket, []byte("auth:"+uuid), data)
	})
}

// GetDeviceAuthMode 获取设备的认证模式，不存在时返回 "mtls"（默认）
func (s *Store) GetDeviceAuthMode(uuid string) string {
	var mode string
	s.store.View(func(tx storage.Tx) error {
		v, err := tx.Get(deviceAuthBucket, []byte("auth:"+uuid))
		if err != nil || v == nil {
			return nil
		}
		// 简单解析 JSON
		mode = parseAuthMode(v)
		return nil
	})
	if mode == "" {
		return "mtls"
	}
	return mode
}

// ListDeviceAuthModes 列出所有设备的认证模式
func (s *Store) ListDeviceAuthModes() []DeviceAuthRecord {
	var records []DeviceAuthRecord
	s.store.View(func(tx storage.Tx) error {
		return tx.ForEach(deviceAuthBucket, func(k, v []byte) error {
			mode := parseAuthMode(v)
			uuid := string(k)
			uuid = strings.TrimPrefix(uuid, "auth:")
			if uuid != "" && mode != "" {
				records = append(records, DeviceAuthRecord{UUID: uuid, AuthMode: mode})
			}
			return nil
		})
	})
	return records
}

// parseAuthMode parses and validates a persisted authentication record.
// Corrupt or unknown values fail closed to the caller's default mTLS mode.
func parseAuthMode(data []byte) string {
	var record DeviceAuthRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return ""
	}
	if record.AuthMode != "mtls" && record.AuthMode != "dynamic_key" {
		return ""
	}
	return record.AuthMode
}
