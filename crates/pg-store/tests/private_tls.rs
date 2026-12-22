#![forbid(unsafe_code)]

use data_encoding::BASE64;
use ds_pg_store::private_tls::{PrivateTls, Refusal};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use ring::{digest, hmac, pbkdf2};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use std::{future::Future, io, num::NonZeroU32, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const NAME: &str = "pg.synthetic.invalid";
const PASSWORD: &[u8] = b"synthetic-test-password";
const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

struct Fixture {
    ca: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    config: Arc<ServerConfig>,
}

fn fixture(expired: bool) -> Fixture {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca = params.self_signed(&root_key).unwrap().der().clone();
    let issuer = Issuer::new(params, root_key);
    let mut params = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    if expired {
        params.not_before = date_time_ymd(2000, 1, 1);
        params.not_after = date_time_ymd(2010, 1, 1);
    }
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = params.signed_by(&key, &issuer).unwrap().der().clone();
    #[expect(deprecated, reason = "Match the experimental client's ring provider")]
    let provider = rustls::crypto::ring::default_provider();
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    Fixture {
        ca,
        leaf,
        config: Arc::new(config),
    }
}

fn run_test(future: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), future)
                .await
                .unwrap();
        });
}

async fn request(stream: &mut DuplexStream) {
    let mut buffer = [0; 8];
    stream.read_exact(&mut buffer).await.unwrap();
    assert_eq!(buffer, SSL_REQUEST);
}

async fn accept(
    mut stream: DuplexStream,
    config: Arc<ServerConfig>,
) -> io::Result<TlsStream<DuplexStream>> {
    request(&mut stream).await;
    stream.write_all(b"S").await.unwrap();
    TlsAcceptor::from(config).accept(stream).await
}

async fn startup(stream: &mut TlsStream<DuplexStream>) {
    assert_eq!(stream.get_ref().1.server_name(), Some(NAME));
    let size = stream.read_u32().await.unwrap();
    assert!((8..=2048).contains(&size));
    let mut packet = vec![0; (size - 4) as usize];
    stream.read_exact(&mut packet).await.unwrap();
    assert_eq!(&packet[..4], &[0, 3, 0, 0]);
    assert!(packet
        .windows(b"user\0ds_coverage\0".len())
        .any(|x| x == b"user\0ds_coverage\0"));
    assert!(!packet.windows(PASSWORD.len()).any(|x| x == PASSWORD));
}

async fn frame(stream: &mut (impl AsyncWrite + Unpin), kind: u8, data: &[u8]) {
    stream.write_u8(kind).await.unwrap();
    stream
        .write_u32(u32::try_from(data.len()).unwrap() + 4)
        .await
        .unwrap();
    stream.write_all(data).await.unwrap();
    stream.flush().await.unwrap();
}

async fn auth(stream: &mut TlsStream<DuplexStream>, code: u32, text: &[u8]) {
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend_from_slice(text);
    frame(stream, b'R', &payload).await;
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin), kind: u8) -> Vec<u8> {
    assert_eq!(stream.read_u8().await.unwrap(), kind);
    let length = stream.read_u32().await.unwrap();
    assert!((4..=4096).contains(&length));
    let mut body = vec![0; (length - 4) as usize];
    stream.read_exact(&mut body).await.unwrap();
    body
}

async fn no_further_bytes(stream: &mut (impl AsyncRead + Unpin)) {
    let mut byte = [0; 1];
    match stream.read(&mut byte).await {
        Ok(0) => (),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => (),
        outcome => panic!("expected a closed transport, got {outcome:?}"),
    }
}

#[test]
fn accepts_only_local_trust_and_the_configured_certificate_name() {
    run_test(async {
        let server = fixture(false);
        assert!(matches!(
            PrivateTls::new(NAME, b"invalid DER"),
            Err(Refusal::InvalidTrust)
        ));
        assert!(matches!(
            PrivateTls::new(NAME, &server.leaf),
            Err(Refusal::InvalidTrust)
        ));
        assert!(matches!(
            PrivateTls::new("https://pg.synthetic.invalid", &server.ca),
            Err(Refusal::InvalidIdentity)
        ));

        let untrusted = fixture(false);
        let expired = fixture(true);
        for (name, ca, config) in [
            ("other.synthetic.invalid", &server.ca, server.config.clone()),
            (NAME, &untrusted.ca, server.config.clone()),
            (NAME, &expired.ca, expired.config),
        ] {
            let (a, b) = tokio::io::duplex(8192);
            let peer = tokio::spawn(async move {
                assert!(accept(b, config).await.is_err());
            });
            let client = PrivateTls::new(name, ca).unwrap();
            assert!(matches!(
                client.connect_on(a, "postgres", PASSWORD).await,
                Err(Refusal::NegotiationFailed)
            ));
            peer.await.unwrap();
        }
    });
}

#[test]
fn refuses_plain_transport_and_unbound_authentication() {
    run_test(async {
        let server = fixture(false);
        let client = PrivateTls::new(NAME, &server.ca).unwrap();
        let (a, mut b) = tokio::io::duplex(8192);
        let peer = tokio::spawn(async move {
            request(&mut b).await;
            b.write_all(b"N").await.unwrap();
            no_further_bytes(&mut b).await;
        });
        assert!(matches!(
            client.connect_on(a, "postgres", PASSWORD).await,
            Err(Refusal::NegotiationFailed)
        ));
        peer.await.unwrap();

        for (code, payload) in [
            (0, b"".as_slice()),
            (3, b""),
            (5, b"salt"),
            (10, b"SCRAM-SHA-256\0\0"),
        ] {
            let (a, b) = tokio::io::duplex(8192);
            let config = server.config.clone();
            let peer = tokio::spawn(async move {
                let mut stream = accept(b, config).await.unwrap();
                startup(&mut stream).await;
                auth(&mut stream, code, payload).await;
                no_further_bytes(&mut stream).await;
            });
            let client = PrivateTls::new(NAME, &server.ca).unwrap();
            assert!(matches!(
                client.connect_on(a, "postgres", PASSWORD).await,
                Err(Refusal::NegotiationFailed)
            ));
            peer.await.unwrap();
        }
    });
}

async fn scram_plus(stream: &mut TlsStream<DuplexStream>, certificate: &[u8], valid_proof: bool) {
    auth(stream, 10, b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0").await;
    let request = read_frame(stream, b'p').await;
    let (mechanism, body) = request.split_at(b"SCRAM-SHA-256-PLUS\0".len());
    assert_eq!(mechanism, b"SCRAM-SHA-256-PLUS\0");
    let (length, first) = body.split_first_chunk::<4>().unwrap();
    assert_eq!(u32::from_be_bytes(*length) as usize, first.len());
    let first = std::str::from_utf8(first).unwrap();
    let gs2 = "p=tls-server-end-point,,";
    let bare = first.strip_prefix(gs2).unwrap();
    let initial_nonce = bare.strip_prefix("n=,r=").unwrap();
    let nonce = format!("{initial_nonce}synthetic-server");
    let salt = b"synthetic-salt";
    let server = format!("r={nonce},s={},i=4096", BASE64.encode(salt));
    auth(stream, 11, server.as_bytes()).await;

    let reply = read_frame(stream, b'p').await;
    let reply = std::str::from_utf8(&reply).unwrap();
    let (final_bare, proof) = reply.rsplit_once(",p=").unwrap();
    let mut channel = gs2.as_bytes().to_vec();
    channel.extend_from_slice(digest::digest(&digest::SHA256, certificate).as_ref());
    assert_eq!(
        final_bare,
        format!("c={},r={nonce}", BASE64.encode(&channel))
    );
    let transcript = format!("{bare},{server},{final_bare}");
    let mut salted = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(4096).unwrap(),
        salt,
        PASSWORD,
        &mut salted,
    );
    let main = hmac::Key::new(hmac::HMAC_SHA256, &salted);
    let client_key = hmac::sign(&main, b"Client Key");
    let stored_key = digest::digest(&digest::SHA256, client_key.as_ref());
    let mac = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref()),
        transcript.as_bytes(),
    );
    let expected: Vec<_> = client_key
        .as_ref()
        .iter()
        .zip(mac.as_ref())
        .map(|(key, mac)| key ^ mac)
        .collect();
    assert_eq!(BASE64.decode(proof.as_bytes()).unwrap(), expected);

    let server_key = hmac::sign(&main, b"Server Key");
    let signature = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref()),
        transcript.as_bytes(),
    );
    let mut signature = signature.as_ref().to_vec();
    if !valid_proof {
        signature[0] ^= 1;
    }
    auth(
        stream,
        12,
        format!("v={}", BASE64.encode(&signature)).as_bytes(),
    )
    .await;
}

#[test]
fn checks_the_scram_plus_binding_and_authenticates_the_server_proof() {
    run_test(async {
        let server = fixture(false);
        for authentic in [false, true] {
            let (a, b) = tokio::io::duplex(8192);
            let config = server.config.clone();
            let leaf = server.leaf.clone();
            let peer = tokio::spawn(async move {
                let mut stream = accept(b, config).await.unwrap();
                startup(&mut stream).await;
                scram_plus(&mut stream, &leaf, authentic).await;
                if authentic {
                    auth(&mut stream, 0, b"").await;
                    frame(&mut stream, b'Z', b"I").await;
                    assert_eq!(read_frame(&mut stream, b'Q').await, b"SELECT 1\0");
                    frame(&mut stream, b'C', b"SELECT 1\0").await;
                    frame(&mut stream, b'Z', b"I").await;
                } else {
                    no_further_bytes(&mut stream).await;
                }
            });
            let tls = PrivateTls::new(NAME, &server.ca).unwrap();
            let result = tls.connect_on(a, "postgres", PASSWORD).await;
            if authentic {
                let (client, connection) = result.ok().unwrap();
                let worker = tokio::spawn(connection);
                assert!(client.simple_query("SELECT 1").await.is_ok());
                drop(client);
                worker.abort();
            } else {
                assert!(matches!(result, Err(Refusal::NegotiationFailed)));
            }
            peer.await.unwrap();
        }
    });
}
