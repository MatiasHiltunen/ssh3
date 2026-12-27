package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/francoismichel/ssh3"
	clientconfig "github.com/francoismichel/ssh3/client/config"
	"github.com/francoismichel/ssh3/util"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestPostQuantumCLITrustAndProxy(t *testing.T) {
	public, private, err := util.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	template, err := util.GenerateCert(private)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "server.pem"), filepath.Join(dir, "server.key")
	if err := util.DumpCertAndKeyToFiles(template, public, private, certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.SignatureAlgorithm != x509.MLDSA65 || leaf.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("unexpected certificate algorithms: %v / %v", leaf.SignatureAlgorithm, leaf.PublicKeyAlgorithm)
	}
	if err := leaf.CheckSignatureFrom(leaf); err != nil {
		t.Fatal(err)
	}
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519} {
		t.Run(group.String(), func(t *testing.T) {
			server, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates:     []tls.Certificate{cert},
				CurvePreferences: []tls.CurveID{group},
				NextProtos:       []string{http3.NextProtoH3},
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			address := server.Addr().(*net.UDPAddr)
			options, err := clientconfig.NewConfig("tester", "127.0.0.1", address.Port, "/", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			// A regular file captures the prompt, then returns EOF on read.
			// Unknown certificates must never be accepted without confirmation.
			tty, err := os.CreateTemp(dir, "prompt")
			if err != nil {
				t.Fatal(err)
			}
			defer tty.Close()
			conn, status := setupQUICConnection(ctx, false, nil, dir, pool, "", nil, nil, options, nil, tty)
			if conn != nil || status == 0 || ctx.Err() != nil {
				t.Fatalf("unexpected result for unknown peer, status %d, context %v", status, ctx.Err())
			}
			prompt, err := os.ReadFile(tty.Name())
			if err != nil {
				t.Fatal(err)
			}
			if group == tls.X25519MLKEM768 && !strings.Contains(string(prompt), util.Sha256Fingerprint(leaf.Raw)) {
				t.Fatal("expected a certificate confirmation prompt for the unknown hybrid peer")
			}
			if group == tls.X25519 && len(prompt) != 0 {
				t.Fatal("classical-only peers must not trigger a trust prompt")
			}
			hosts := ssh3.KnownHosts{options.CanonicalHostFormat(): {leaf}}
			for _, proxy := range []*net.UDPAddr{nil, address} {
				for _, insecure := range []bool{false, true} {
					conn, status := setupQUICConnection(ctx, insecure, nil, dir, pool, "", hosts, nil, options, proxy, nil)
					if group == tls.X25519 {
						if conn != nil || status == 0 || ctx.Err() != nil {
							t.Fatalf("expected prompt downgrade rejection, status %d, context %v", status, ctx.Err())
						}
						continue
					}
					if conn == nil || status != 0 {
						t.Fatalf("hybrid handshake failed, status %d", status)
					}
					state := conn.ConnectionState().TLS
					_ = conn.CloseWithError(0, "test complete")
					if state.CurveID != group || (!insecure && len(state.VerifiedChains) == 0) {
						t.Fatalf("group %v, verified chains %d", state.CurveID, len(state.VerifiedChains))
					}
				}
			}
			if !pool.Equal(x509.NewCertPool()) {
				t.Fatal("host-specific trust leaked into another hop's root pool")
			}
		})
	}
}
