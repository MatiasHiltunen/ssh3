use std::{sync::Arc, time::Duration};

use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, ServerConfig, TransportErrorCode,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use rustls::{
    NamedGroup, RootCertStore,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use ssh3_quinn::{
    ConversationIdError, client_config_for_certificate, client_config_insecure,
    client_config_with_webpki_roots, generate_conversation_id, self_signed_server_config,
};

// Construct peers outside the SSH3 builders to exercise the actual negotiation.
fn classical_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    })
}

fn classical_server() -> (ServerConfig, CertificateDer<'static>) {
    let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = key.cert.der().clone();
    let private = PrivatePkcs8KeyDer::from(key.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(classical_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], private.into())
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls).unwrap();
    (ServerConfig::with_crypto(Arc::new(crypto)), cert)
}

fn classical_client(cert: CertificateDer<'static>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(classical_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()))
}

type Handshake = Result<Connection, ConnectionError>;

async fn connect(server: ServerConfig, client: ClientConfig) -> (Handshake, Handshake) {
    let bind = "127.0.0.1:0".parse().unwrap();
    let listener = Endpoint::server(server, bind).unwrap();
    let dialer = Endpoint::client(bind).unwrap();
    let dialing = dialer
        .connect_with(client, listener.local_addr().unwrap(), "localhost")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(async { listener.accept().await.unwrap().await }, dialing)
    })
    .await
    .expect("QUIC handshake timed out")
}

fn negotiated_group(connection: &Connection) -> NamedGroup {
    connection
        .handshake_data()
        .unwrap()
        .downcast::<HandshakeData>()
        .unwrap()
        .negotiated_key_exchange_group
}

async fn assert_no_common_group(server: ServerConfig, client: ClientConfig) {
    let (accepted, connected) = connect(server, client).await;
    let ConnectionError::TransportError(err) = accepted.unwrap_err() else {
        panic!("expected a local TLS rejection");
    };
    assert_eq!(
        err.code,
        TransportErrorCode::crypto(rustls::AlertDescription::HandshakeFailure.into())
    );
    assert!(err.reason.contains("NoKxGroupsInCommon"), "{err}");
    connected.unwrap_err();
}

#[tokio::test]
async fn ssh3_peers_negotiate_hybrid_key_exchange() {
    let (server, cert) = self_signed_server_config(vec!["localhost".into()]).unwrap();
    for client in [
        client_config_for_certificate(cert).unwrap(),
        client_config_insecure().unwrap(),
    ] {
        let (accepted, connected) = connect(server.clone(), client).await;
        let ids = [accepted.unwrap(), connected.unwrap()].map(|connection| {
            assert_eq!(negotiated_group(&connection), NamedGroup::X25519MLKEM768);
            generate_conversation_id(&connection).unwrap()
        });
        assert_eq!(ids[0], ids[1]);
    }
}

#[tokio::test]
async fn server_rejects_classical_only_client() {
    let (server, cert) = self_signed_server_config(vec!["localhost".into()]).unwrap();
    assert_no_common_group(server, classical_client(cert)).await;
}

#[tokio::test]
async fn clients_reject_classical_only_server_even_insecure() {
    let (server, cert) = classical_server();
    for client in [
        client_config_for_certificate(cert).unwrap(),
        client_config_with_webpki_roots().unwrap(),
        client_config_insecure().unwrap(),
    ] {
        assert_no_common_group(server.clone(), client).await;
    }
}

#[tokio::test]
async fn externally_established_classical_connections_are_rejected() {
    let (server, cert) = classical_server();
    let (accepted, connected) = connect(server, classical_client(cert)).await;
    for connection in [accepted.unwrap(), connected.unwrap()] {
        assert_eq!(negotiated_group(&connection), NamedGroup::X25519);
        assert!(matches!(
            ssh3_quinn::QuinnDatagramSender::new(connection.clone()),
            Err(ConversationIdError::PostQuantumRequired)
        ));
        assert!(matches!(
            generate_conversation_id(&connection),
            Err(ConversationIdError::PostQuantumRequired)
        ));
    }
}

#[tokio::test]
async fn generated_certificate_supports_ml_dsa_65_handshake_signatures() {
    // Limit this independent test client to ML-DSA-65. TLS must actually
    // verify CertificateVerify with that scheme for the handshake to succeed.
    let (server, cert) = self_signed_server_config(vec!["localhost".into()]).unwrap();
    let mut provider = aws_lc_rs::default_provider();
    let algorithms = &mut provider.signature_verification_algorithms;
    let index = algorithms
        .mapping
        .iter()
        .position(|(scheme, _)| *scheme == rustls::SignatureScheme::ML_DSA_65)
        .unwrap();
    algorithms.mapping = &algorithms.mapping[index..=index];
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    let (accepted, connected) = connect(server, client).await;
    accepted.unwrap();
    assert_eq!(
        negotiated_group(&connected.unwrap()),
        NamedGroup::X25519MLKEM768
    );
}
