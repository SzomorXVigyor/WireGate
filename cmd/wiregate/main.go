package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/SzomorXVigyor/WireGate/internal/api"
	"github.com/SzomorXVigyor/WireGate/internal/firewall"
	"github.com/SzomorXVigyor/WireGate/internal/wgmanager"
)

const (
	maxRequestBodyBytes = 1 << 20 // 1 MiB
	minAuthTokenLen     = 16
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "run /healthz probe and exit")
	flag.Parse()

	if *healthcheck {
		os.Exit(runHealthcheck("http://127.0.0.1:9101/healthz"))
	}

	setupLogger("wiregate", getEnv("LOG_LEVEL", "INFO"))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	agentPort, err := parsePort(firstNonEmpty(os.Getenv("WIREGATE_PORT"), os.Getenv("WG_AGENT_PORT")), 9100)
	if err != nil {
		slog.Error("invalid_agent_port", "error", err)
		os.Exit(1)
	}
	wgIface := getEnv("WG_INTERFACE", "wg0")
	if err := firewall.ValidateInterfaceName(wgIface); err != nil {
		slog.Error("invalid_wg_interface", "iface", wgIface, "error", err)
		os.Exit(1)
	}
	ethIface := getEnv("WG_CONTROL_IFACE", "eth0")
	if err := firewall.ValidateInterfaceName(ethIface); err != nil {
		slog.Error("invalid_control_interface", "iface", ethIface, "error", err)
		os.Exit(1)
	}
	authToken := firstNonEmpty(os.Getenv("WIREGATE_AUTH_TOKEN"), os.Getenv("VPN_AGENT_AUTH_TOKEN"))
	if authToken == "" {
		slog.Error("missing_required_env", "key", "WIREGATE_AUTH_TOKEN / VPN_AGENT_AUTH_TOKEN")
		os.Exit(1)
	}
	if len(authToken) < minAuthTokenLen {
		slog.Error("weak_auth_token", "min_length", minAuthTokenLen)
		os.Exit(1)
	}

	mgr := wgmanager.NewManager(wgmanager.OSRunner{}, wgIface, ethIface, agentPort)
	if orchIP := strings.TrimSpace(os.Getenv("WG_ORCHESTRATOR_IP")); orchIP != "" {
		if err := mgr.SetOrchestratorIP(orchIP); err != nil {
			slog.Error("invalid_orchestrator_ip", "error", err)
			os.Exit(1)
		}
	}
	if err := mgr.ApplyBootstrapFirewall(ctx); err != nil {
		slog.Error("wiregate_bootstrap_firewall_failed", "error", err)
		os.Exit(1)
	}

	// Bind control API strictly to eth0 IPv4 so VPN peers on wg0 can NEVER reach :9100
	bindAddr, err := resolveInterfaceBindAddr(ethIface, agentPort)
	if err != nil {
		slog.Error("resolve_control_bind_failed", "iface", ethIface, "error", err)
		os.Exit(1)
	}
	lis, err := net.Listen("tcp4", bindAddr)
	if err != nil {
		slog.Error("listen_control_failed", "addr", bindAddr, "error", err)
		os.Exit(1)
	}

	// Bind localhost-only healthcheck probe synchronously so bind failures are logged and fatal.
	probeLis, err := net.Listen("tcp4", "127.0.0.1:9101")
	if err != nil {
		_ = lis.Close()
		slog.Error("listen_probe_failed", "addr", "127.0.0.1:9101", "error", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Handler:           requestLogger(newControlHandler(mgr, authToken)),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	probeMux := http.NewServeMux()
	probeMux.HandleFunc("GET /healthz", healthzHandler)
	probeSrv := &http.Server{
		Handler:           probeMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() {
		if err := probeSrv.Serve(probeLis); err != nil && err != http.ErrServerClosed {
			slog.Error("wiregate_probe_server_error", "error", err)
			stop()
		}
	}()

	go func() {
		slog.Info("wiregate_listening", "addr", lis.Addr().String(), "wg_iface", wgIface, "control_iface", ethIface)
		if err := srv.Serve(lis); err != nil && err != http.ErrServerClosed {
			slog.Error("wiregate_server_error", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	slog.Info("wiregate_shutting_down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	_ = probeSrv.Shutdown(shutCtx)
	mgr.Teardown(shutCtx)
	slog.Info("wiregate_stopped")
}

func newControlHandler(mgr *wgmanager.Manager, authToken string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthzHandler)

	authWrap := func(h http.HandlerFunc) http.Handler {
		return requireBearerToken(authToken, h)
	}

	mux.Handle("POST /v1/configure", authWrap(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		var req api.ConfigureServerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		resp, err := mgr.ConfigureServer(r.Context(), req)
		if err != nil {
			if api.IsValidationError(err) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			slog.Error("wg_configure_failed", "error", err)
			http.Error(w, "failed to configure wireguard server", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, resp)
	}))

	mux.Handle("POST /v1/peers", authWrap(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		var req api.UpsertPeerRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		if err := mgr.UpsertPeer(r.Context(), req); err != nil {
			if api.IsNotConfiguredError(err) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			if api.IsValidationError(err) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			slog.Error("wg_upsert_peer_failed", "error", err)
			http.Error(w, "failed to update peer", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	mux.Handle("DELETE /v1/peers", authWrap(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
		var req struct {
			PublicKey string `json:"publicKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}
		if err := mgr.RemovePeer(r.Context(), req.PublicKey); err != nil {
			if api.IsNotConfiguredError(err) {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			if api.IsValidationError(err) {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			slog.Error("wg_remove_peer_failed", "error", err)
			http.Error(w, "failed to remove peer", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	mux.Handle("GET /v1/status", authWrap(func(w http.ResponseWriter, r *http.Request) {
		st, err := mgr.GetStatus(r.Context())
		if err != nil {
			slog.Warn("wg_status_failed", "error", err)
			http.Error(w, "failed to inspect wireguard status", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, st)
	}))

	return mux
}

func setupLogger(service, levelStr string) {
	var level slog.Level
	switch strings.ToUpper(strings.TrimSpace(levelStr)) {
	case "DEBUG":
		level = slog.LevelDebug
	case "WARN", "WARNING":
		level = slog.LevelWarn
	case "ERROR":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	h := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(h).With("service", service))
}

func runHealthcheck(url string) int {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 1
	}
	return 0
}

func healthzHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func requireBearerToken(expected string, next http.Handler) http.Handler {
	expectedBytes := []byte(expected)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authz) <= 7 || !strings.EqualFold(authz[:7], "Bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		got := []byte(strings.TrimSpace(authz[7:]))
		if subtle.ConstantTimeCompare(got, expectedBytes) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sr, r)
		if r.URL.Path == "/healthz" {
			return
		}
		slog.Info("http_request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", sr.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func resolveInterfaceBindAddr(ifaceName string, port int) (string, error) {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", fmt.Errorf("lookup interface %s: %w", ifaceName, err)
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return "", fmt.Errorf("list addrs on %s: %w", ifaceName, err)
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
			return fmt.Sprintf("%s:%d", ipnet.IP.To4().String(), port), nil
		}
	}
	return "", fmt.Errorf("no IPv4 address found on interface %s", ifaceName)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func getEnv(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func parsePort(raw string, fallback int) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q: must be between 1 and 65535", raw)
	}
	return n, nil
}
