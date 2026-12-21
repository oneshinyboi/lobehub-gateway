package gateway

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDeviceRoutingByPrincipal(t *testing.T) {
	s := NewServer(Config{ServiceToken: "service-token"})
	s.authTimeout = time.Second
	ts := httptest.NewServer(s.Routes())
	defer ts.Close()

	// A request with neither routing input is still rejected.
	res := postJSON(t, ts.URL+"/api/device/status", "service-token", `{}`)
	assertStatus(t, res, http.StatusBadRequest)
	assertBody(t, res, "Missing userId or workspaceId")

	// A workspace-scoped WS handshake needs only workspaceId.
	ws := dialTestWS(t, ts.URL, "/ws?workspaceId=w1&deviceId=d1")
	defer ws.close()
	ws.sendJSON(t, map[string]any{"type": "auth", "token": "service-token"})
	assertWSJSON(t, ws, map[string]any{"type": "auth_success"})

	// Workspace-scoped HTTP calls (userId + workspaceId, or workspaceId alone)
	// reach the workspace:<id> pool.
	for _, body := range []string{`{"workspaceId":"w1"}`, `{"userId":"u1","workspaceId":"w1"}`} {
		res = postJSON(t, ts.URL+"/api/device/status", "service-token", body)
		assertStatus(t, res, http.StatusOK)
		assertJSON(t, res, map[string]any{"deviceCount": float64(1), "online": true})
	}
	res = postJSON(t, ts.URL+"/api/device/devices", "service-token", `{"userId":"u1","workspaceId":"w1"}`)
	assertStatus(t, res, http.StatusOK)
	var list struct {
		Devices []GatewayDevice `json:"devices"`
	}
	decodeJSON(t, res, &list)
	if len(list.Devices) != 1 || list.Devices[0].DeviceID != "d1" {
		t.Fatalf("unexpected workspace devices: %+v", list.Devices)
	}

	// Pools are isolated: the personal pool of the same user and another
	// workspace see nothing.
	for _, body := range []string{`{"userId":"u1"}`, `{"userId":"u1","workspaceId":"w2"}`} {
		res = postJSON(t, ts.URL+"/api/device/status", "service-token", body)
		assertStatus(t, res, http.StatusOK)
		assertJSON(t, res, map[string]any{"deviceCount": float64(0), "online": false})
	}

	// A connection without workspaceId stays in the personal pool.
	personal := dialTestWS(t, ts.URL, "/ws?userId=u2&deviceId=d2")
	defer personal.close()
	personal.sendJSON(t, map[string]any{"type": "auth", "token": "service-token"})
	assertWSJSON(t, personal, map[string]any{"type": "auth_success"})
	res = postJSON(t, ts.URL+"/api/device/status", "service-token", `{"userId":"u2"}`)
	assertJSON(t, res, map[string]any{"deviceCount": float64(1), "online": true})
	res = postJSON(t, ts.URL+"/api/device/status", "service-token", `{"userId":"u2","workspaceId":"w1"}`)
	assertJSON(t, res, map[string]any{"deviceCount": float64(1), "online": true})
}

func TestWorkspaceJWTClaimsRouteToWorkspacePrincipal(t *testing.T) {
	jwks, signClaims := testJWTClaimsSigner(t)
	s := NewServer(Config{JWKSPublicKey: jwks, ServiceToken: "service-token"})
	s.authTimeout = time.Second
	ts := httptest.NewServer(s.Routes())
	defer ts.Close()

	token := signClaims(map[string]any{
		"exp":          time.Now().Add(time.Minute).Unix(),
		"iat":          time.Now().Unix(),
		"nbf":          time.Now().Add(-time.Minute).Unix(),
		"purpose":      "workspace-device-connect",
		"sub":          "w1",
		"workspace_id": "w1",
	})
	ws := dialTestWS(t, ts.URL, "/ws?workspaceId=w1&deviceId=d1")
	defer ws.close()
	ws.sendJSON(t, map[string]any{"type": "auth", "token": token, "tokenType": "jwt"})
	assertWSJSON(t, ws, map[string]any{"type": "auth_success"})
	res := postJSON(t, ts.URL+"/api/device/status", "service-token", `{"workspaceId":"w1"}`)
	assertJSON(t, res, map[string]any{"deviceCount": float64(1), "online": true})

	// The same workspace token cannot join another workspace.
	other := dialTestWS(t, ts.URL, "/ws?workspaceId=w2&deviceId=d1")
	defer other.close()
	other.sendJSON(t, map[string]any{"type": "auth", "token": token, "tokenType": "jwt"})
	msg := other.readJSON(t)
	if msg["type"] != "auth_failed" || msg["reason"] != "principal mismatch" {
		t.Fatalf("expected principal mismatch auth_failed, got %#v", msg)
	}

	// A personal (user) token cannot authenticate a workspace connection.
	personalToken := signClaims(map[string]any{
		"exp": time.Now().Add(time.Minute).Unix(),
		"iat": time.Now().Unix(),
		"nbf": time.Now().Add(-time.Minute).Unix(),
		"sub": "u1",
	})
	third := dialTestWS(t, ts.URL, "/ws?workspaceId=w1&deviceId=d2")
	defer third.close()
	third.sendJSON(t, map[string]any{"type": "auth", "token": personalToken, "tokenType": "jwt"})
	msg = third.readJSON(t)
	if msg["type"] != "auth_failed" || msg["reason"] != "principal mismatch" {
		t.Fatalf("expected principal mismatch auth_failed, got %#v", msg)
	}
}

func testJWTClaimsSigner(t *testing.T) (string, func(map[string]any) string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := json.Marshal(map[string]any{
		"keys": []map[string]string{{
			"alg": "RS256",
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(jwks), func(claims map[string]any) string {
		t.Helper()
		header, err := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT"})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
		sum := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
}

func TestToolCallReconnectKeepsRequestAndConnectionIdentity(t *testing.T) {
	s := NewServer(Config{ServiceToken: "service-token"})
	ts := httptest.NewServer(s.Routes())
	defer ts.Close()
	connect := func(path string) *testWS {
		ws := dialTestWS(t, ts.URL, path)
		ws.sendJSON(t, map[string]any{"type": "auth", "token": "service-token"})
		assertWSJSON(t, ws, map[string]any{"type": "auth_success"})
		return ws
	}
	path := "/ws?userId=u1&deviceId=d1&connectionId=cli-1&channel=cli"
	ws := connect(path)
	result := make(chan dispatchStatus, 1)
	h := s.hub("user:u1")
	payload := map[string]any{"type": "tool_call_request", "requestId": "stable-id", "toolCall": map[string]any{"apiName": "echo"}}
	go func() { _, status := h.dispatchToolCall("d1", "stable-id", 2*time.Second, payload); result <- status }()
	first := ws.readJSON(t)
	ws.close()
	other := connect("/ws?userId=u1&deviceId=d1&connectionId=desktop-1&channel=desktop")
	defer other.close()
	wsExpectNoMessage(t, other, 30*time.Millisecond)
	replacement := connect(path)
	defer replacement.close()
	retried := replacement.readJSON(t)
	if !bytes.Equal(mustJSON(t, first), mustJSON(t, retried)) {
		t.Fatalf("retry changed request: %v / %v", first, retried)
	}
	replacement.sendJSON(t, map[string]any{"type": "tool_call_response", "requestId": "stable-id", "result": map[string]any{"success": true}})
	if <-result != dispatchOK {
		t.Fatal("retry did not resolve original request")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestToolCallWaitsForInitiallyOfflineDevice(t *testing.T) {
	h := newHub("user:u1")
	_, status := h.dispatchToolCall("d1", "missing", 15*time.Millisecond, map[string]any{"type": "tool_call_request"})
	if status != dispatchOffline {
		t.Fatalf("want offline after recovery, got %v", status)
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.pending) != 0 {
		t.Fatal("expired request leaked")
	}
}
