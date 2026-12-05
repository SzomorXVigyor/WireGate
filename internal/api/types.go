// Package api defines the HTTP request, response, and typed error contracts for WireGate.
package api

import (
	"errors"
	"fmt"
	"time"
)

// ErrNotConfigured indicates that a live peer mutation was attempted before POST /v1/configure succeeded.
var ErrNotConfigured = errors.New("wireguard server interface is not configured yet")

// IsNotConfiguredError reports whether err indicates the WireGuard interface is not yet configured (HTTP 409).
func IsNotConfiguredError(err error) bool {
	return errors.Is(err, ErrNotConfigured)
}

// ValidationError marks an error as safe to return to the API caller with HTTP 400.
type ValidationError struct {
	msg string
	err error
}

func (e *ValidationError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	if e.err != nil {
		return e.err.Error()
	}
	return "validation failed"
}

func (e *ValidationError) Unwrap() error {
	return e.err
}

func NewValidationError(msg string) error {
	return &ValidationError{msg: msg}
}

func ValidationErrorf(format string, args ...any) error {
	return &ValidationError{msg: fmt.Sprintf(format, args...)}
}

func WrapValidationError(err error) error {
	if err == nil {
		return nil
	}
	var ve *ValidationError
	if errors.As(err, &ve) {
		return err
	}
	return &ValidationError{err: err}
}

func IsValidationError(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

// PeerSpec describes one WireGuard peer applied to kernel wg0 inside WireGate.
type PeerSpec struct {
	PublicKey    string   `json:"publicKey"`
	PresharedKey string   `json:"presharedKey,omitempty"`
	AllowedIPs   []string `json:"allowedIps"`
}

// ConfigureServerRequest configures the wg0 interface, firewall isolation rules, and full peer list.
type ConfigureServerRequest struct {
	PrivateKey    string     `json:"privateKey"`
	ListenPort    int        `json:"listenPort"` // Container internal UDP port (default 51820)
	SubnetCIDR    string     `json:"subnetCidr"` // e.g. 172.22.0.0/16
	ServerIP      string     `json:"serverIp"`   // e.g. 172.22.0.1
	SystemRelayIP string     `json:"systemRelayIp"`
	MTU           int        `json:"mtu"`
	Peers         []PeerSpec `json:"peers"`
}

// ConfigureServerResponse is returned by POST /v1/configure.
type ConfigureServerResponse struct {
	Applied   bool   `json:"applied"`
	Interface string `json:"interface"`
	PublicKey string `json:"publicKey"`
	PeerCount int    `json:"peerCount"`
}

// UpsertPeerRequest live-adds, updates, or atomically rotates a single WireGuard peer.
type UpsertPeerRequest struct {
	Peer             PeerSpec `json:"peer"`
	ReplacePublicKey string   `json:"replacePublicKey,omitempty"`
}

// PeerStatus captures live kernel WireGuard peer telemetry from `wg show <iface>`.
type PeerStatus struct {
	PublicKey           string     `json:"publicKey"`
	Endpoint            string     `json:"endpoint,omitempty"`
	AllowedIPs          []string   `json:"allowedIps,omitempty"`
	LastHandshakeAt     *time.Time `json:"lastHandshakeAt,omitempty"`
	HandshakeAgeSeconds *int64     `json:"handshakeAgeSeconds,omitempty"`
	Connected           bool       `json:"connected"`
	RxBytes             uint64     `json:"rxBytes"`
	TxBytes             uint64     `json:"txBytes"`
}

// ServerStatusResponse is returned by GET /v1/status.
type ServerStatusResponse struct {
	Configured    bool         `json:"configured"`
	Interface     string       `json:"interface"`
	PublicKey     string       `json:"publicKey,omitempty"`
	ListenPort    int          `json:"listenPort,omitempty"`
	UptimeSeconds int64        `json:"uptimeSeconds"`
	RxBytes       uint64       `json:"rxBytes"`
	TxBytes       uint64       `json:"txBytes"`
	Peers         []PeerStatus `json:"peers"`
}
