use std::sync::Arc;

use rustls::{crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use super::{client_config, BootstrapSignatureVerifier, ServerCertVerifier};

fn server(classical_only: bool, mismatched_key: bool) -> Arc<ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = if mismatched_key {
        rcgen::KeyPair::generate().unwrap()
    } else {
        cert.key_pair
    };
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = if classical_only {
        vec![aws_lc_rs::kx_group::X25519]
    } else {
        vec![aws_lc_rs::kx_group::X25519MLKEM768]
    };
    let key = provider
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(key.serialize_der()).into())
        .unwrap();
    let cert = rustls::sign::CertifiedKey::new(vec![cert.cert.der().clone()], key);
    let mut server = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(cert)));
    server.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(server)
}

async fn exporter(server: Arc<ServerConfig>, client: &TlsConnector) -> anyhow::Result<[u8; 32]> {
    let (a, b) = tokio::io::duplex(65536);
    let acceptor = TlsAcceptor::from(server);
    let (client, server) = tokio::join!(
        client.connect("localhost".try_into()?, a),
        acceptor.accept(b)
    );
    let client = client?;
    let server = server?;
    let client = client.get_ref().1;
    assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
    assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
    let ekm = client.export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))?;
    assert_eq!(
        ekm,
        server.get_ref().1.export_keying_material(
            [0; 32],
            b"EXPORTER-Channel-Binding",
            Some(&[])
        )?
    );
    Ok(ekm)
}

#[tokio::test]
async fn same_certificate_and_nonce_on_two_connections_produce_distinct_quote_challenges() {
    let server = server(false, false);
    let client = TlsConnector::from(Arc::new(client_config(b"h2")));
    let a = exporter(server.clone(), &client).await.unwrap();
    let b = exporter(server, &client).await.unwrap();
    assert_ne!(a, b);
    let challenge =
        |ekm| atakit_attestation::compute_tls_bootstrap_qualifying_data_v3(&[1; 32], &[2; 32], ekm);
    assert_ne!(challenge(&a), challenge(&b));
}

#[tokio::test]
async fn bootstrap_rejects_classical_only_and_invalid_certificate_verify() {
    let client = TlsConnector::from(Arc::new(client_config(b"h2")));
    assert!(exporter(server(true, false), &client).await.is_err());
    assert!(exporter(server(false, true), &client).await.is_err());
}

#[test]
fn leaf_certificate_validity_includes_both_endpoints() {
    use rustls::{pki_types::UnixTime, CertificateError, Error};
    use std::time::Duration;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2026, 1, 1);
    let start = params.not_before.unix_timestamp() as u64;
    let end = params.not_after.unix_timestamp() as u64;
    let cert = params
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let verifier = BootstrapSignatureVerifier {
        algorithms: aws_lc_rs::default_provider().signature_verification_algorithms,
    };
    let check = |seconds| {
        verifier.verify_server_cert(
            cert.der(),
            &[],
            &"localhost".try_into().unwrap(),
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
        )
    };
    assert_eq!(
        check(start - 1).unwrap_err(),
        Error::InvalidCertificate(CertificateError::NotValidYet)
    );
    check(start).unwrap();
    check(end).unwrap();
    assert_eq!(
        check(end + 1).unwrap_err(),
        Error::InvalidCertificate(CertificateError::Expired)
    );
}
