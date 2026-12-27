use std::fmt;

use quinn::{Connection, crypto::rustls::HandshakeData};
use ssh3_core::ConversationId;

pub const SSH3_EXPORTER_LABEL: &[u8] = b"EXPORTER-SSH3";
pub const SSH3_CONVERSATION_ID_LEN: usize = 32;

#[derive(Debug)]
pub enum ConversationIdError {
    Export(quinn::crypto::ExportKeyingMaterialError),
    PostQuantumRequired,
    ConnectionMismatch,
}

impl fmt::Display for ConversationIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Export(err) => {
                write!(f, "failed to export conversation keying material: {err:?}")
            }
            Self::PostQuantumRequired => write!(f, "SSH3 requires TLS 1.3 with X25519MLKEM768"),
            Self::ConnectionMismatch => {
                write!(f, "SSH3 conversation does not match the QUIC connection")
            }
        }
    }
}

impl std::error::Error for ConversationIdError {}

/// Check the actual QUIC handshake, including for caller-provided endpoints.
pub fn generate_conversation_id(
    connection: &Connection,
) -> Result<ConversationId, ConversationIdError> {
    let mut id = [0; SSH3_CONVERSATION_ID_LEN];
    // The exporter requires a completed handshake. Only then is it safe to
    // query Quinn's rustls handshake data, which assumes a negotiated group.
    connection
        .export_keying_material(&mut id, SSH3_EXPORTER_LABEL, &[])
        .map_err(ConversationIdError::Export)?;
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok());
    if !handshake.is_some_and(|data| {
        data.negotiated_key_exchange_group == rustls::NamedGroup::X25519MLKEM768
    }) {
        connection.close(1u32.into(), b"SSH3 requires X25519MLKEM768");
        return Err(ConversationIdError::PostQuantumRequired);
    }
    Ok(id)
}

/// Check a separately supplied connection before using it for SSH3 I/O.
pub fn verify_conversation_id(
    connection: &Connection,
    expected: ConversationId,
) -> Result<(), ConversationIdError> {
    if generate_conversation_id(connection)? != expected {
        return Err(ConversationIdError::ConnectionMismatch);
    }
    Ok(())
}
