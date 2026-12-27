package ssh3_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/francoismichel/ssh3"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Start with two mutually compatible, trusted, classical-only configurations.
func classicalTLSConfigs(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	server = &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:       []string{http3.NextProtoH3},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	client = &tls.Config{
		RootCAs:          roots,
		NextProtos:       []string{http3.NextProtoH3},
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	return server, client
}

func requireHandshakeFailure(t *testing.T, ctx context.Context, address string, config *tls.Config) {
	t.Helper()
	conn, err := quic.DialAddr(ctx, address, config, nil)
	if err == nil {
		defer conn.CloseWithError(0, "test complete")
		t.Fatalf("unexpectedly negotiated %v", conn.ConnectionState().TLS.CurveID)
	}
	// QUIC CRYPTO_ERROR + TLS handshake_failure (40). Timeouts and certificate
	// failures must not count as evidence that the peer refused a downgrade.
	var transportErr *quic.TransportError
	if !errors.As(err, &transportErr) || !transportErr.Remote || transportErr.ErrorCode != 0x100+40 {
		t.Fatalf("expected a remote TLS handshake_failure, got %v", err)
	}
}

func TestPostQuantumDynamicServerAndConnectionBinding(t *testing.T) {
	selected, client := classicalTLSConfigs(t)
	base := &tls.Config{
		CurvePreferences:   []tls.CurveID{tls.CurveP256},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, nil },
	}
	var requests atomic.Int32
	h3 := &http3.Server{
		TLSConfig: base,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}),
	}
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	srv := ssh3.NewServer(30_000, 10, h3, nil)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(packet) }()
	defer func() {
		_ = srv.Close()
		if err := <-done; err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	address := packet.LocalAddr().String()
	requireHandshakeFailure(t, ctx, address, client)
	hybrid := ssh3.ConfigureTLSConfig(client)
	dial := func() *quic.Conn {
		t.Helper()
		conn, err := quic.DialAddr(ctx, address, hybrid, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.CloseWithError(0, "test complete") })
		state := conn.ConnectionState().TLS
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 || len(state.VerifiedChains) == 0 {
			t.Fatalf("expected trusted hybrid TLS 1.3, got version %x, group %v, chains %d", state.Version, state.CurveID, len(state.VerifiedChains))
		}
		return conn
	}
	first, second := dial(), dial()
	if _, err := ssh3.NewServerConversation(ctx, nil, first, second, 30_000, ssh3.ThisVersion()); err == nil {
		t.Fatal("server accepted a datagram sender belonging to another connection")
	}
	state := first.ConnectionState().TLS
	conv, err := ssh3.NewClientConversation(30_000, 10, &state)
	if err != nil {
		t.Fatal(err)
	}
	defer conv.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+address+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Proto = "ssh3"
	err = conv.EstablishClientConversation(req, &http3.Transport{}, second, ssh3.AVAILABLE_CLIENT_VERSIONS)
	if err == nil || ctx.Err() != nil || requests.Load() != 0 {
		t.Fatalf("swapped connection must be rejected before CONNECT, got %v and %d requests", err, requests.Load())
	}
	if !slices.Equal(base.CurvePreferences, []tls.CurveID{tls.CurveP256}) ||
		!slices.Equal(selected.CurvePreferences, []tls.CurveID{tls.X25519}) ||
		!slices.Equal(client.CurvePreferences, []tls.CurveID{tls.X25519}) {
		t.Fatal("SSH3 mutated a caller's TLS configuration")
	}
}

func TestPostQuantumRejectsClassicalServerAndExternalConnections(t *testing.T) {
	server, client := classicalTLSConfigs(t)
	listener, err := quic.ListenAddr("127.0.0.1:0", server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	address := listener.Addr().String()
	requireHandshakeFailure(t, ctx, address, ssh3.ConfigureTLSConfig(client))

	// A caller can supply an already-established QUIC connection. Verify
	// that neither side will use its classical TLS exporter for SSH3.
	out, err := quic.DialAddr(ctx, address, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer out.CloseWithError(0, "test complete")
	in, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer in.CloseWithError(0, "test complete")
	state := out.ConnectionState().TLS
	if state.CurveID != tls.X25519 || !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
		t.Fatal("expected a verified classical test connection")
	}
	if _, err := ssh3.NewClientConversation(30_000, 10, &state); err == nil {
		t.Error("client accepted a classical connection")
	}
	if _, err := ssh3.NewServerConversation(ctx, nil, in, in, 30_000, ssh3.ThisVersion()); err == nil {
		t.Error("server accepted a classical connection")
	}
}

func TestPostQuantumRejectsUnverifiedHandshakeState(t *testing.T) {
	for name, state := range map[string]*tls.ConnectionState{
		"missing":        nil,
		"incomplete":     {Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768},
		"wrong protocol": {Version: tls.VersionTLS12, HandshakeComplete: true, CurveID: tls.X25519MLKEM768},
		"unknown group":  {Version: tls.VersionTLS13, HandshakeComplete: true},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ssh3.GenerateConversationID(state); err == nil {
				t.Fatal("accepted a TLS state without a completed hybrid handshake")
			}
		})
	}
}
