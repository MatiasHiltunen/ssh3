# Post-quantum transport review

Reviewed against `8678fca` on 2026-12-26. The original builders relied on TLS defaults, and the conversation constructors used a TLS exporter without requiring a particular negotiated group. A connection with classical key exchange could therefore become an SSH3 session.

## Policy and deployment

- Both implementations require TLS 1.3 and the single hybrid group `X25519MLKEM768`. The client and server each enforce it. This includes the outer and inner connections of Go proxy jumps. A peer that only supports X25519 or another classical group fails the handshake.
- The built-in configurations disable QUIC early data. The SSH3 layer checks the negotiated group and binds the HTTP/3 conversation to the connection through the existing `EXPORTER-SSH3` value. The exporter label, wire format and authentication methods are unchanged.
- New self-signed certificates use ML-DSA-65. The OpenSSL helper needs version 3.5 or later and writes a seed-only PKCS#8 private key. The Go server can generate the files directly with `-generate-selfsigned-cert`. Use fresh paths and verify the new certificate's fingerprint over an independent channel before updating client trust.
- Existing trusted certificates, including classical ones, remain accepted. The Rust CLI still generates a temporary server key at startup. Verify certificates or pin the expected identity. Insecure mode cannot authenticate the server. Avoid TLS key logging outside controlled debugging.
- User authentication still supports the existing SSH keys, agents, passwords and OIDC. The transport policy does not cover external identity providers, ACME or traffic beyond a forwarding endpoint. It does not resolve the [previously documented Rust RSA dependency advisory](../RUST_VALIDATION.md#dependency-security-findings).

## Library migration

Go applications that dial QUIC themselves can call `ssh3.ConfigureTLSConfig(base)` to get a restricted copy of the TLS config. The server applies this restriction to dynamic TLS selections too. Keep HTTP/3 ALPN configured and disable early data. The SSH3 constructors reject classical handshakes even on caller-created connections. A custom stream or datagram adapter must send only on the verified transport.

Rust applications should use the `ssh3_quinn` configuration helpers. Keep early data disabled on custom endpoints. Quinn cannot reliably identify previously received early data after a caller hands over a completed connection. A caller-provided classical connection can finish TLS outside SSH3, but SSH3 rejects it before starting HTTP/3. The pinned Quinn 0.11.12 release exposes the negotiated group through its internal `__rustls-post-quantum-test` feature. Check this API and the locked `quinn-proto` implementation on upgrades.

Rust HTTP/3 request and server handles now retain the connection ID. Handle the conversation errors returned by `new_client`, `new_server` and `ServerConnectionDriver::new`. Use `accept_and_route_channel` in place of routing a detached pair of streams. `QuinnDatagramSender::new` is fallible, and `route_registered_datagram` takes the verified connection ID. Raw byte parsers and stream adapters rely on their caller for provenance.

## Local verification

Linux amd64, Go 1.27.5, Rust 1.101.0, OpenSSL 3.5.10. These checks cover protocol behavior and interoperability. They do not constitute a formal security proof or a new dependency audit.

| Check | Result |
| --- | --- |
| Rust QUIC and HTTP/3 tests | 19 passed. Includes hybrid handshakes, ML-DSA-65 signature verification, classical-only rejection, trust checks and swapped connections. |
| Rust workspace, unfiltered | 113 passed, 7 failed at the mock agent's Unix socket bind with permission denied. All 16 non-agent Rust–Go interoperability cases passed. |
| Go tests and builds | `make test` passed all 8 suites. The race detector, password-disabled tests, vet, module verification and both Linux builds passed. |
| Go policy tests with `GODEBUG=tlsmlkem=0` | Passed three times. Explicit configuration enforces the group even when defaults change. |
| Go enabled integration, seed 1793665053 | 18 passed, 2 failed. Both 0.1.5 release candidates negotiated X25519MLKEM768 and returned HTTP 200 after authentication. The sandbox denied their shell launch. |
| OpenSSL helper | Signature and key type verified, private key mode 0600, overwrite refused. All 18 current-server integration cases passed with the generated files. |
| Formatting and lint | Rustfmt, gofmt and whitespace checks passed. Clippy completed with style warnings in the client, server and vendored HTTP/3 dependency. |

The two legacy server processes run with `GODEBUG=tlsmlkem=1` to enable hybrid TLS in their Go 1.21 modules when built by a current toolchain. This tests old SSH3 wire behavior on a hybrid-capable transport. Existing classical-only binaries cannot connect. The GitHub workflow runs unfiltered suites on Linux.

Run these checks in a disposable Linux environment with a test account, Unix domain sockets, and the required Go and Rust toolchains. The enabled Go integration suite additionally needs the users, SSH keys and permissions configured by [the build workflow](../.github/workflows/build.yml). Run the suites sequentially when they share an account.

```sh
cargo test --locked -p ssh3-quinn -p ssh3-h3
cargo test --locked --workspace --no-fail-fast
GODEBUG=tlsmlkem=0 go test -count=3 -run PostQuantum . ./cmd
go test -race ./...
go test -tags disable_password_auth ./...
go vet ./...
CGO_ENABLED=1 make client server
make integration-tests
```

Standards and library references include [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [Go TLS configuration](https://pkg.go.dev/crypto/tls#Config) and [OpenSSL ML-DSA key formats](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-DSA/).
