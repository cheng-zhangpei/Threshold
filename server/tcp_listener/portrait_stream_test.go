package tcplistener

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"Threshold/pkg/dynkey"
	"Threshold/pkg/types"
	"Threshold/server/decision"
	v2 "Threshold/server/decision/v2"
)

func TestPortraitPostureRejectsNewV3BeforeBackendDial(t *testing.T) {
	var connections atomic.Int32
	_, port := startRawBackend(t, func(c net.Conn) { connections.Add(1); c.Close() })
	analyzer := decision.NewAsyncAnalyzer(v2.NewDefaultEngine(nil), nil, nil, 16)
	defer analyzer.Stop()
	for i := 0; i < 3; i++ {
		ctx := &types.ConnectionContext{ConnectionID: fmt.Sprint(i), UserID: "stream-device", DeviceUUID: "stream-device", TargetAddr: "app"}
		ctx.RecordEvent("DELETE /x")
		analyzer.ObserveOperation(ctx, &types.ParsedRequest{OpKey: "DELETE /x"}, types.L0)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, blocked := analyzer.Blocked("stream-device", "stream-device"); blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("finding missing")
		}
		time.Sleep(time.Millisecond)
	}
	manager := dynkey.NewManagerWithSecret("portrait-stream-secret", 60, 1)
	defer manager.Stop()
	cert, key := selfSignedCertFiles(t)
	lp := freePort(t)
	stop := startListenerWithDeps(t, Config{ListenAddr: fmt.Sprintf("127.0.0.1:%d", lp), CertFile: cert, KeyFile: key, MaxPayloadSize: 1 << 20, WriteTimeout: time.Second, DialTimeout: time.Second}, nil, nil, Deps{DynKey: manager, Analyzer: analyzer})
	defer stop()
	nonce := make([]byte, DynKeyNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, manager.DeriveKey("stream-device", manager.CurrentBucket()))
	mac.Write(nonce)
	packet, err := marshalHandshakeV3(HandshakeV3{Handshake: Handshake{UUID: "stream-device", AddrFamily: AddrIPv4, IP: "127.0.0.1", Port: port}, AuthMode: AuthModeDynKey, RequiredCapabilities: CapabilityStreamV1, Nonce: nonce, Token: mac.Sum(nil)})
	if err != nil {
		t.Fatal(err)
	}
	conn := tlsDial(t, fmt.Sprintf("127.0.0.1:%d", lp))
	defer conn.Close()
	if err := sendFrame(conn, packet); err != nil {
		t.Fatal(err)
	}
	status, _, err := readRespStatus(conn)
	if err != nil || status != StatusBlocked {
		t.Fatalf("new v3 admitted: status=%d err=%v", status, err)
	}
	if connections.Load() != 0 {
		t.Fatal("blocked device dialed real backend")
	}
}
