package ssh3

import (
	"crypto/tls"
	"errors"

	"github.com/quic-go/quic-go"
)

var errPostQuantumRequired = errors.New("SSH3 requires a completed TLS 1.3 handshake with X25519MLKEM768")

// ConfigureTLSConfig returns a copy restricted to SSH3's hybrid key exchange.
// Apply the same restriction when a server selects a configuration per client.
// Trust roots, certificate selection and verification hooks remain unchanged.
func ConfigureTLSConfig(base *tls.Config) *tls.Config {
	if base == nil {
		base = &tls.Config{}
	}
	cfg := base.Clone()
	cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS13)
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	if selectConfig := cfg.GetConfigForClient; selectConfig != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			selected, err := selectConfig(hello)
			if err != nil || selected == nil {
				return selected, err
			}
			return ConfigureTLSConfig(selected), nil
		}
	}
	return cfg
}

func checkHandshake(state *tls.ConnectionState) error {
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		return errPostQuantumRequired
	}
	return nil
}

// An existing QUIC connection can come from an external listener or dialer.
// Never process early data under a previous session's keys.
func connectionID(conn *quic.Conn) (ConversationID, error) {
	if conn == nil {
		return ConversationID{}, errPostQuantumRequired
	}
	state := conn.ConnectionState()
	if state.Used0RTT {
		return ConversationID{}, errors.New("SSH3 does not accept QUIC 0-RTT")
	}
	return GenerateConversationID(&state.TLS)
}
