//! Experimental authentication over a caller-supplied byte stream. Route and
//! descriptor admission belong to the separate storage worker, not to TLS.
use ring::digest::{self, SHA256, SHA384, SHA512};
use rustls::{
    client::Resumption,
    pki_types::{CertificateDer, ServerName},
    ClientConfig, RootCertStore,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::{
    config::{ChannelBinding as PgChannelBinding, SslMode, SslNegotiation},
    tls::{ChannelBinding, TlsConnect, TlsStream},
    Client,
};
use tokio_rustls::{client::TlsStream as RustlsStream, TlsConnector};
use x509_parser::{oid_registry::*, parse_x509_certificate};

pub(crate) const MAX_CERTIFICATE_BYTES: usize = 16 * 1024;
pub(crate) const MAX_PASSWORD_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidIdentity,
    InvalidTrust,
    InvalidRequest,
    NegotiationFailed,
}

pub struct PrivateTls {
    identity: ServerName<'static>,
    config: Arc<ClientConfig>,
}

impl PrivateTls {
    /// Use one explicitly supplied CA certificate and a verification name.
    /// The name is never resolved to an address by this module.
    pub fn new(identity: &str, ca_der: &[u8]) -> Result<Self, Refusal> {
        if identity.is_empty() || identity.len() > 253 {
            return Err(Refusal::InvalidIdentity);
        }
        let identity = ServerName::try_from(identity)
            .map_err(|_| Refusal::InvalidIdentity)?
            .to_owned();
        let anchor = certificate(ca_der).ok_or(Refusal::InvalidTrust)?;
        if !anchor.is_ca() {
            return Err(Refusal::InvalidTrust);
        }
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der))
            .map_err(|_| Refusal::InvalidTrust)?;
        #[expect(deprecated, reason = "Pin ring for the synthetic classical TLS suite")]
        let provider = rustls::crypto::ring::default_provider();
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| Refusal::InvalidTrust)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.resumption = Resumption::disabled();
        config.enable_early_data = false;
        Ok(Self {
            identity,
            config: Arc::new(config),
        })
    }

    /// Authenticate using verified TLS and SCRAM-SHA-256-PLUS on a stream
    /// selected by the caller. This function never creates or selects a socket.
    pub async fn connect_on<S>(
        self,
        stream: S,
        database: &str,
        password: &[u8],
    ) -> Result<
        (
            Client,
            impl Future<Output = Result<(), tokio_postgres::Error>>,
        ),
        Refusal,
    >
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
            return Err(Refusal::InvalidRequest);
        }
        let mut config = super::session_config(database).ok_or(Refusal::InvalidRequest)?;
        config
            .ssl_mode(SslMode::Require)
            .ssl_negotiation(SslNegotiation::Postgres)
            .channel_binding(PgChannelBinding::Require)
            .password(password);
        tokio::time::timeout(
            Duration::from_secs(8),
            config.connect_raw(stream, Handshake(self)),
        )
        .await
        .map_err(|_| Refusal::NegotiationFailed)?
        .map_err(|_| Refusal::NegotiationFailed)
    }
}

fn certificate(der: &[u8]) -> Option<x509_parser::certificate::X509Certificate<'_>> {
    if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    let (tail, cert) = parse_x509_certificate(der).ok()?;
    (tail.is_empty() && cert.signature_algorithm == cert.tbs_certificate.signature).then_some(cert)
}

// RFC 5929 tls-server-end-point uses the leaf certificate digest selected
// by its signature hash. Unknown or ambiguous algorithms fail closed here.
fn endpoint_digest(der: &[u8]) -> Option<digest::Digest> {
    let signature = certificate(der)?.signature_algorithm.algorithm;
    let hash = if signature == OID_PKCS1_SHA256WITHRSA || signature == OID_SIG_ECDSA_WITH_SHA256 {
        &SHA256
    } else if signature == OID_PKCS1_SHA384WITHRSA || signature == OID_SIG_ECDSA_WITH_SHA384 {
        &SHA384
    } else if signature == OID_PKCS1_SHA512WITHRSA || signature == OID_SIG_ECDSA_WITH_SHA512 {
        &SHA512
    } else {
        return None;
    };
    Some(digest::digest(hash, der))
}

struct Handshake(PrivateTls);

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> TlsConnect<S> for Handshake {
    type Stream = VerifiedStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Stream>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let tls = TlsConnector::from(self.0.config)
                .connect(self.0.identity, stream)
                .await?;
            let endpoint = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .and_then(|cert| endpoint_digest(cert.as_ref()))
                .ok_or_else(|| io::Error::other("TLS channel binding unavailable"))?;
            Ok(VerifiedStream { tls, endpoint })
        })
    }
}

struct VerifiedStream<S> {
    tls: RustlsStream<S>,
    endpoint: digest::Digest,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for VerifiedStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::tls_server_end_point(self.endpoint.as_ref().to_vec())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for VerifiedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_read(cx, out)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VerifiedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}
