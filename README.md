<div align="center">
<img src="resources/figures/ssh3.png" style="display: block; width: 60%">
</div>

> [!NOTE]
> SSH3 is still experimental, and the protocol name may still change. The protocol remains SSH-style session and channel semantics carried over QUIC and HTTP/3 Extended CONNECT, but the implementation and surrounding product surface are still evolving.

# SSH3 over HTTP/3
SSH3 maps RFC 4254-style remote session semantics onto QUIC, TLS 1.3, and HTTP/3 Extended CONNECT. The project aims to preserve familiar SSH workflows while adding HTTP-native authentication and QUIC-native transport features such as datagram forwarding.

This repository currently contains two implementations:

- The original Go client and server in [`cmd/ssh3`](cmd/ssh3) and [`cmd/ssh3-server`](cmd/ssh3-server)
- An in-progress Rust rewrite in [`crates/`](crates)

> [!WARNING]
> Do not treat either implementation as production-hardened. The protocol and code are still under active development, and the Rust rewrite is focused on correctness and interoperability first, not product completeness.

## Status
The Go implementation is still the broadest end-user CLI surface. The Rust workspace now covers the protocol core, QUIC/HTTP/3 bootstrap, auth, session handling, PTY shells, resize and signal forwarding, forwarding runtimes, and real Rust<->Go interoperability tests.

The Rust side is no longer just a codec experiment. It includes working client and server binaries, but some operational features are still Go-only today.

## Post-quantum transport

Both SSH3 implementations require TLS 1.3 with **X25519MLKEM768** on every QUIC hop. This group combines X25519 with ML-KEM-768. Clients and servers reject peers that offer only classical key exchange. Upgrade both ends and any Go proxy jump hosts before deploying. SSH3 disables 0-RTT and checks the negotiated group before processing a conversation.

The Rust server, Go `-generate-selfsigned-cert` option and [OpenSSL helper](generate_openssl_selfsigned_certificate.sh) generate **ML-DSA-65** self-signed certificates. The helper requires OpenSSL 3.5 or later. Existing certificates remain usable with hybrid key exchange. Certificate trust and hostname checks still matter. The development option `--insecure` skips certificate trust checks and leaves the key exchange requirement in place.

This policy covers SSH3 transport. Publicly issued certificates, user keys, agent signatures and OIDC tokens can still use classical signatures. See [policy, library migration and verification](validation/POST_QUANTUM.md) for details.

## Feature Status
| Capability | Go CLI/server | Rust workspace | Notes |
| --- | --- | --- | --- |
| QUIC + HTTP/3 SSH3 transport | Yes | Yes | Rust uses `quinn` plus a patched vendored `h3` crate. |
| Session shell and exec | Yes | Yes | Covered by unit and real-binary interop tests. |
| PTY shell, resize, and signal forwarding | Yes | Yes | Real-binary resize and signal interop are covered in both directions. |
| Public-key auth | Yes | Yes | Ed25519, P-256, and RSA are covered. |
| Password auth | Yes | Yes | Go password auth depends on platform support for the system password backend. |
| OpenID Connect auth | Yes | Yes | Tokens are now bound to the SSH3 conversation via nonce checking. |
| SSH agent auth | Yes | Yes | |
| SSH agent forwarding | Yes | Yes | |
| Direct TCP forwarding | Yes | Yes | Rust runtime supports it; Rust CLI does not yet expose forwarding flags. |
| Direct UDP forwarding | Yes | Yes | Rust runtime supports it; Rust CLI does not yet expose forwarding flags. |
| Proxy jump | Yes | No | Currently Go-only. |
| Secret URL path / hidden server path | Yes | No | Currently Go-only. |
| Public certificate automation | Yes | No | Go server supports Let's Encrypt flows; Rust server is self-signed only today. |

## Repository Layout
- [`cmd/ssh3`](cmd/ssh3): original Go client binary
- [`cmd/ssh3-server`](cmd/ssh3-server): original Go server binary
- [`crates/ssh3-proto`](crates/ssh3-proto): wire format, messages, and forwarding headers
- [`crates/ssh3-core`](crates/ssh3-core): conversation and channel runtime
- [`crates/ssh3-quinn`](crates/ssh3-quinn): QUIC bindings
- [`crates/ssh3-h3`](crates/ssh3-h3): HTTP/3 bootstrap and CONNECT handling
- [`crates/ssh3-auth`](crates/ssh3-auth): public-key, password-adjacent helpers, and OIDC verification
- [`crates/ssh3-client`](crates/ssh3-client): Rust client library and binary
- [`crates/ssh3-server`](crates/ssh3-server): Rust server library and binary
- [`internal/interop`](internal/interop): Go helpers used by the Rust real-binary interop suite

## Building
### Rust
Use a recent stable Rust toolchain.

```bash
cargo build --workspace
cargo run -p ssh3-client -- --help
cargo run -p ssh3-server -- --help
```

Current Rust CLI surfaces:

```text
$ cargo run -p ssh3-client -- --help
Usage: ssh3-client [OPTIONS] <URL> [COMMAND]...

$ cargo run -p ssh3-server -- --help
Usage: ssh3-server [OPTIONS]
```

For the Rust client, prefer file-backed secret flags such as `--password-file`, `--bearer-token-file`, and `--oidc-client-secret-file` over passing secrets directly on the command line. File-backed secrets are less likely to leak through shell history, process listings, and CI logs.

### Go
Use Go 1.27.3 or newer. Prefer the latest patch release.

```bash
go build -o ssh3 ./cmd/ssh3
CGO_ENABLED=1 go build -o ssh3-server ./cmd/ssh3-server
```

If you need to build the Go server on a system without the Linux shadow-password headers used by password auth, build it without that feature:

```bash
go build -tags disable_password_auth -o ssh3-server ./cmd/ssh3-server
```

## Quickstart
### Local Rust server + Rust client
The Rust server currently starts with a self-signed certificate, so the client example below uses `--insecure`.

Start a local server:

```bash
cargo run -p ssh3-server -- \
  --bind 127.0.0.1:4433 \
  --user "$USER" \
  --require-auth \
  --authorized-identity ~/.ssh/authorized_keys
```

Unauthenticated development servers are limited to loopback addresses (`127.0.0.0/8`,
`::1`, and IPv4-mapped loopback). Binding to other IPv4/IPv6 addresses, including
wildcards such as `0.0.0.0` and `::`, requires authentication. `--require-auth`
enforces the existing per-user identity lookup; `--authorized-identity` and
`--enable-password-login` also enable authentication automatically. Password login
must be supported on the host or use a programmatic verifier.

For deliberately insecure development only, `--allow-insecure-unauthenticated-remote`
explicitly permits an unauthenticated external listener and emits a warning.
Library users have the corresponding `ServerConfig::allow_insecure_unauthenticated_remote`
option, which defaults to `false`. Existing endpoints and direct connection handlers
enforce the same restriction. The override does not disable configured authentication
or change TLS trust checks.

Connect with a private key:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --identity ~/.ssh/id_ed25519 \
  https://127.0.0.1:4433/ssh3-term
```

Run a remote command instead of requesting a shell:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --identity ~/.ssh/id_ed25519 \
  https://127.0.0.1:4433/ssh3-term \
  -- "printf 'hello from ssh3\n'"
```

### Go server for public-facing deployment features
If you need the current public-certificate automation, secret URL path, proxy jump, or forwarding CLI surface, use the Go binaries today.

Example Go server with a public certificate:

```bash
ssh3-server -generate-public-cert my-domain.example.org -url-path /ssh3
```

Example Go client:

```bash
ssh3 -privkey ~/.ssh/id_ed25519 username@my-domain.example.org/ssh3
```

## Authentication
### Public key
Rust client:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --identity ~/.ssh/id_ed25519 \
  https://127.0.0.1:4433/ssh3-term
```

### SSH agent
Rust client:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --agent \
  https://127.0.0.1:4433/ssh3-term
```

To forward the local agent into the remote session:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --agent \
  --forward-agent \
  https://127.0.0.1:4433/ssh3-term
```

### Password
Enable password login on the server:

```bash
cargo run -p ssh3-server -- \
  --bind 127.0.0.1:4433 \
  --user "$USER" \
  --require-auth \
  --enable-password-login
```

Then connect with the client:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --password-file /path/to/password.txt \
  https://127.0.0.1:4433/ssh3-term
```

### OpenID Connect
Rust client OIDC uses flags rather than a config file:

```bash
cargo run -p ssh3-client -- \
  --insecure \
  --user "$USER" \
  --use-oidc https://issuer.example \
  --oidc-client-id your-client-id \
  --oidc-client-secret-file /path/to/oidc-client-secret.txt \
  https://127.0.0.1:4433/ssh3-term
```

Authorized OIDC identities can be listed in `authorized_identities` alongside public keys:

```text
oidc <client_id> <issuer_url> <email>
```

## Testing
The Rust workspace is the primary verification path in this repository.

Run the full Rust suite:

```bash
cargo test
```

Run the deepest Rust/Go interoperability matrix:

```bash
cargo test -p ssh3-client
```

That interop suite exercises real Rust and Go binaries against each other, including:

- Exec and shell sessions
- PTY allocation, resize, and signal forwarding
- Public-key, password, and OIDC auth
- SSH agent auth and agent forwarding
- TCP and UDP forwarding

Download dependencies and run the Go checks:

```bash
go mod download
go test ./...
go test -race ./...
go vet ./...
```

## Known Gaps
- The Rust server is intentionally minimal today: self-signed certificates only, no secret URL path, and no public certificate automation.
- The Rust CLI does not yet expose TCP forwarding, UDP forwarding, or proxy jump flags even though the underlying runtime is implemented and tested.
- The Rust `h3` patch in `third_party/h3` handles arbitrary `:protocol=ssh3` values. The Go `quic-go` patch in `third_party/quic-go` preserves SSH3 datagram framing; see its provenance notes and [`GO_VALIDATION.md`](GO_VALIDATION.md).

## Security
SSH3 is promising, but this project still needs substantial review before it should be trusted in production. The protocol surface combines TLS 1.3, QUIC, HTTP authorization, and SSH-style channel semantics, so the right standard is a long period of review and interoperability hardening, not “it seems to work on my machine”.

Use it in labs, CI, private environments, and interop experiments. Do not rely on it yet as a drop-in production replacement for OpenSSH.
