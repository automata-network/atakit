//! GPU evidence shared by Portal and the session verifier.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

pub const MAX_REPORT: usize = 8192;
pub const MAX_CERTIFICATE_CHAIN: usize = 5120;

pub fn report_nonce(challenge: &[u8; 32], session_key_fingerprint: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"ATAKIT_GPU_NONCE_V1")
        .chain_update(challenge)
        .chain_update(session_key_fingerprint)
        .finalize()
        .into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum GpuKind {
    #[serde(rename = "nvidia-spdm-1.1")]
    NvidiaSpdm11,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuAttestation {
    pub kind: GpuKind,
    #[serde(serialize_with = "encode", deserialize_with = "decode_report")]
    pub report: Vec<u8>,
    #[serde(serialize_with = "encode", deserialize_with = "decode_chain")]
    pub certificate_chain: Vec<u8>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub auxiliary: (),
}

fn encode<S: Serializer>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&URL_SAFE_NO_PAD.encode(value))
}

fn decode_report<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    decode(d, MAX_REPORT)
}

fn decode_chain<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    decode(d, MAX_CERTIFICATE_CHAIN)
}

fn decode<'de, D: Deserializer<'de>>(d: D, limit: usize) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(d)?;
    if text.is_empty() || text.len() > (limit * 4).div_ceil(3) {
        return Err(D::Error::custom("invalid GPU evidence length"));
    }
    URL_SAFE_NO_PAD.decode(text).map_err(D::Error::custom)
}
