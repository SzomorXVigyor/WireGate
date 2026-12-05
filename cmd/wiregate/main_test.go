package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SzomorXVigyor/WireGate/internal/api"
	"github.com/SzomorXVigyor/WireGate/internal/wgmanager"
)

type stubRunner struct {
	pubKey string
}

func (s *stubRunner) Run(_ context.Context, _ string, name string, args ...string) (string, error) {
	joined := name + " " + strings.Join(args, " ")
	switch joined {
	case "wg show wg0 public-key":
		return s.pubKey + "\n", nil
	case "wg show wg0 listen-port":
		return "51820\n", nil
	default:
		return "", nil
	}
}

func testKey(fill byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fill + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestParsePortValidation(t *testing.T) {
	if p, err := parsePort("", 9100); err != nil || p != 9100 {
		t.Fatalf("empty port: got (%d, %v), want (9100, nil)", p, err)
	}
	if p, err := parsePort("9200", 9100); err != nil || p != 9200 {
		t.Fatalf("valid port: got (%d, %v), want (9200, nil)", p, err)
	}
	for _, bad := range []string{"0", "-1", "65536", "99999", "abc"} {
		if _, err := parsePort(bad, 9100); err == nil {
			t.Fatalf("expected error for invalid port %q", bad)
		}
	}
}

func TestAuthMiddlewareAndControlHandlers(t *testing.T) {
	const token = "super-secret-wiregate-token-1234"
	mgr := wgmanager.NewManager(&stubRunner{pubKey: testKey(2)}, "wg0", "eth0", 9100)
	h := newControlHandler(mgr, token)

	doReq := func(method, path, auth string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if s, ok := body.(string); ok {
				buf.WriteString(s)
			} else if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. /healthz is unauthenticated.
	if rec := doReq(http.MethodGet, "/healthz", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz: got %d, want 200", rec.Code)
	}

	// 2. Auth middleware enforces Bearer token on /v1/*.
	for _, badAuth := range []string{"", "Basic abc", "Bearer wrong-token", "Bearer "} {
		if rec := doReq(http.MethodGet, "/v1/status", badAuth, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /v1/status with %q: got %d, want 401", badAuth, rec.Code)
		}
	}

	// Case-insensitive Bearer prefix works and reports configured=false before configure.
	rec := doReq(http.MethodGet, "/v1/status", "bearer "+token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/status with valid token: got %d, want 200", rec.Code)
	}
	var st api.ServerStatusResponse
	if err := json.NewDecoder(rec.Body).Decode(&st); err != nil || st.Configured {
		t.Fatalf("expected configured=false before configure, got st=%+v err=%v", st, err)
	}

	// 3. Before first configure, POST /v1/peers and DELETE /v1/peers must return 409 Conflict.
	if rec := doReq(http.MethodPost, "/v1/peers", "Bearer "+token, api.UpsertPeerRequest{
		Peer: api.PeerSpec{PublicKey: testKey(3), AllowedIPs: []string{"172.22.0.10/32"}},
	}); rec.Code != http.StatusConflict {
		t.Fatalf("POST /v1/peers before configure: got %d, want 409", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/peers", "Bearer "+token, map[string]string{
		"publicKey": testKey(3),
	}); rec.Code != http.StatusConflict {
		t.Fatalf("DELETE /v1/peers before configure: got %d, want 409", rec.Code)
	}

	// 4. Invalid JSON and validation errors return 400 Bad Request.
	if rec := doReq(http.MethodPost, "/v1/configure", "Bearer "+token, "{bad-json"); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /v1/configure bad JSON: got %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/v1/configure", "Bearer "+token, api.ConfigureServerRequest{
		PrivateKey: testKey(1),
		ListenPort: 70000,
		SubnetCIDR: "172.22.0.0/16",
		ServerIP:   "172.22.0.1",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /v1/configure invalid listenPort: got %d, want 400", rec.Code)
	}

	// 5. Valid configure -> 200, then UpsertPeer -> 204, RemovePeer -> 204.
	if rec := doReq(http.MethodPost, "/v1/configure", "Bearer "+token, api.ConfigureServerRequest{
		PrivateKey: testKey(1),
		ListenPort: 51820,
		SubnetCIDR: "172.22.0.0/16",
		ServerIP:   "172.22.0.1",
		MTU:        1420,
	}); rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/configure valid: got %d (%s), want 200", rec.Code, rec.Body.String())
	}

	peerKey := testKey(5)
	if rec := doReq(http.MethodPost, "/v1/peers", "Bearer "+token, api.UpsertPeerRequest{
		Peer: api.PeerSpec{PublicKey: peerKey, AllowedIPs: []string{"172.22.0.10/32"}},
	}); rec.Code != http.StatusNoContent {
		t.Fatalf("POST /v1/peers valid: got %d (%s), want 204", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/v1/peers", "Bearer "+token, map[string]string{
		"publicKey": peerKey,
	}); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/peers valid: got %d (%s), want 204", rec.Code, rec.Body.String())
	}
}
