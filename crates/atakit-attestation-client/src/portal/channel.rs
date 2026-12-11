//! Portal HTTP transport. Only the probe variant can open a connection on send.
use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{anyhow, ensure, Context, Result};
use futures_util::{stream, StreamExt};
use http_body_util::BodyExt;
use hyper::client::conn::http2::{Builder, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use reqwest::{Body, IntoUrl, Method, RequestBuilder, Response, ResponseBuilderExt, Url};
use rustls::{pki_types::ServerName, NamedGroup, ProtocolVersion};
use tokio::{
    net::TcpStream,
    time::{timeout, timeout_at, Instant},
};

use super::tls_pin::client_config;

pub const PORTAL_TLS_REQUIREMENTS: &str =
    "portal handshake requires TLS 1.3 with X25519MLKEM768 and format 3; older ring-only portals are incompatible";

pub fn probe_handshake_failed(error: &reqwest::Error) -> bool {
    let mut cause = std::error::Error::source(error);
    while let Some(err) = cause {
        if err.is::<rustls::Error>()
            || err
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(|inner| inner.is::<rustls::Error>())
        {
            return true;
        }
        cause = err.source();
    }
    false
}

pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub fn probe_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(client_config(b"http/1.1"))
        .redirect(reqwest::redirect::Policy::none())
}

#[derive(Debug, thiserror::Error)]
#[error("PortalConnectionClosed: the attested HTTP/2 connection closed")]
pub struct PortalConnectionClosed;

#[derive(Debug, thiserror::Error)]
#[error(
    "PortalCertificateChanged: portal TLS certificate or attestation key changed during polling"
)]
pub struct PortalCertificateChanged;

#[derive(Clone, Debug)]
pub struct PortalHttpClient {
    // Builds request bodies and headers for both transports. Only probes execute via reqwest.
    requests: reqwest::Client,
    connection: Option<(Url, SendRequest<Body>)>,
    polling: Option<Arc<Polling>>,
    pub(super) read_only: bool,
}

#[derive(Debug)]
struct Polling {
    options: Arc<super::tls::BootstrapOptions>,
    cert_sha256: [u8; 32],
    ak_fingerprint: Option<[u8; 32]>,
    port: u16,
    replacement: tokio::sync::Mutex<ReconnectState>,
}

#[derive(Debug, Default)]
enum ReconnectState {
    #[default]
    Disconnected,
    RetryAfter(Instant),
    Connected(PortalHttpClient),
    IdentityChanged,
}

impl Polling {
    async fn client(&self, deadline: Instant) -> Result<PortalHttpClient> {
        let mut state = self.replacement.lock().await;
        match &*state {
            ReconnectState::IdentityChanged => return Err(anyhow!(PortalCertificateChanged)),
            ReconnectState::Connected(client) if !client.is_closed() => return Ok(client.clone()),
            ReconnectState::RetryAfter(next_attempt) => {
                tokio::time::sleep_until(*next_attempt).await
            }
            _ => {}
        }

        let backoff = Duration::from_secs(2);
        // Concurrent pollers share the retry delay, even if this caller is cancelled.
        *state = ReconnectState::RetryAfter(Instant::now() + backoff);
        let fresh = timeout_at(deadline, self.options.reconnect(self.port)).await;
        *state = ReconnectState::RetryAfter(Instant::now() + backoff);
        let fresh = fresh??;
        if fresh.identity().cert_sha256 != self.cert_sha256
            || (self.ak_fingerprint.is_some()
                && fresh.identity().ak_fingerprint != self.ak_fingerprint)
        {
            *state = ReconnectState::IdentityChanged;
            return Err(anyhow!(PortalCertificateChanged));
        }
        *state = ReconnectState::Connected(fresh.client.clone());
        Ok(fresh.client)
    }
}

impl PortalHttpClient {
    pub fn unverified(client: reqwest::Client) -> Self {
        Self {
            requests: client,
            read_only: false,
            polling: None,
            connection: None,
        }
    }

    pub(crate) async fn connect(
        host: &str,
        port: u16,
        address: Option<SocketAddr>,
    ) -> Result<(Self, Vec<u8>, [u8; 32])> {
        let handshake = async {
            let origin = Url::parse(&super::portal_url(host, port, "/"))?;
            let hostname = host.trim_start_matches('[').trim_end_matches(']');
            let tcp = match address {
                Some(addr) => TcpStream::connect(addr).await?,
                None => TcpStream::connect((hostname, port)).await?,
            };
            let tls = tokio_rustls::TlsConnector::from(Arc::new(client_config(b"h2")))
                .connect(ServerName::try_from(hostname.to_owned())?, tcp)
                .await
                .context(PORTAL_TLS_REQUIREMENTS)?;
            let (_, conn) = tls.get_ref();
            ensure!(
                conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
                    && conn.negotiated_key_exchange_group().map(|g| g.name())
                        == Some(NamedGroup::X25519MLKEM768)
                    && conn.alpn_protocol() == Some(b"h2"),
                "portal requires TLS 1.3, X25519MLKEM768 and h2"
            );
            let cert = conn
                .peer_certificates()
                .and_then(|certs| certs.first())
                .context("missing portal leaf certificate")?
                .to_vec();
            let ekm =
                conn.export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))?;
            Ok((Self::http2(origin, tls).await?, cert, ekm))
        };
        timeout(Duration::from_secs(30), handshake)
            .await
            .context("portal connection timed out")?
    }

    async fn http2(
        origin: Url,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    ) -> Result<Self> {
        let (sender, driver) = Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .adaptive_window(true)
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(60))
            .keep_alive_while_idle(true)
            .handshake(TokioIo::new(stream))
            .await?;
        tokio::spawn(driver);
        Ok(Self {
            requests: probe_builder().build()?,
            read_only: false,
            polling: None,
            connection: Some((origin, sender)),
        })
    }

    pub(crate) fn enable_polling(
        &mut self,
        options: Arc<super::tls::BootstrapOptions>,
        cert_sha256: [u8; 32],
        ak_fingerprint: Option<[u8; 32]>,
        port: u16,
    ) {
        self.polling = Some(Arc::new(Polling {
            options,
            cert_sha256,
            ak_fingerprint,
            port,
            replacement: Default::default(),
        }));
    }

    pub fn is_closed(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|(_, sender)| sender.is_closed())
    }

    /// Polling alone may open a new connection. The new sender stays private to GET.
    pub async fn poll_get(&self, url: &str, request_timeout: Duration) -> Result<Response> {
        let deadline = Instant::now()
            .checked_add(request_timeout)
            .context("portal polling deadline overflow")?;
        let poll = async {
            if !self.is_closed() {
                match self
                    .get(url)
                    .timeout(deadline.saturating_duration_since(Instant::now()))
                    .send()
                    .await
                {
                    Err(error) if error.is::<PortalConnectionClosed>() => (),
                    result => return result,
                }
            }
            let polling = self.polling.as_ref().ok_or(PortalConnectionClosed)?;
            let client = polling.client(deadline).await?;
            client
                .get(url)
                .timeout(deadline.saturating_duration_since(Instant::now()))
                .send()
                .await
        };
        timeout_at(deadline, poll).await?
    }

    pub fn get(&self, url: impl IntoUrl) -> PortalRequest<'_> {
        self.request(Method::GET, url)
    }
    pub fn post(&self, url: impl IntoUrl) -> PortalRequest<'_> {
        self.request(Method::POST, url)
    }
    fn request(&self, method: Method, url: impl IntoUrl) -> PortalRequest<'_> {
        PortalRequest {
            client: self,
            request: self.requests.request(method, url),
        }
    }
}

pub struct PortalRequest<'a> {
    client: &'a PortalHttpClient,
    request: RequestBuilder,
}

impl PortalRequest<'_> {
    pub fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        http::HeaderName: TryFrom<K>,
        <http::HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        http::HeaderValue: TryFrom<V>,
        <http::HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        self.request = self.request.header(key, value);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.request = self.request.timeout(timeout);
        self
    }

    pub fn json(mut self, data: &impl serde::Serialize) -> Self {
        self.request = self.request.json(data);
        self
    }

    pub fn body(mut self, body: impl Into<Body>) -> Self {
        self.request = self.request.body(body);
        self
    }

    pub async fn send(self) -> Result<Response> {
        let Some((origin, sender)) = &self.client.connection else {
            return self.request.send().await.map_err(|error| {
                if probe_handshake_failed(&error) {
                    anyhow!(error).context(PORTAL_TLS_REQUIREMENTS)
                } else {
                    anyhow!(error)
                }
            });
        };
        let req = self.request.build()?;
        ensure!(
            !self.client.read_only || req.method() == Method::GET,
            "a reconnected polling connection only accepts GET"
        );
        ensure!(
            req.url().origin() == origin.origin(),
            "request authority differs from the attested portal connection"
        );
        let deadline = Instant::now()
            .checked_add(req.timeout().copied().unwrap_or(Duration::from_secs(300)))
            .context("portal deadline overflow")?;
        let url = req.url().clone();
        let mut req: hyper::Request<Body> = req.try_into()?;
        *req.version_mut() = hyper::Version::HTTP_2;
        let classify = |error: hyper::Error| {
            if sender.is_closed() || error.is_closed() {
                anyhow!(PortalConnectionClosed)
            } else {
                anyhow!(error)
            }
        };
        let mut sender = sender.clone();
        timeout_at(deadline, sender.ready())
            .await?
            .map_err(classify)?;
        let resp = timeout_at(deadline, sender.send_request(req))
            .await?
            .map_err(classify)?;
        let (parts, body) = resp.into_parts();
        let mut builder = hyper::Response::builder()
            .status(parts.status)
            .version(parts.version)
            .url(url);
        *builder.headers_mut().expect("valid response status") = parts.headers;
        builder
            .extensions_mut()
            .expect("valid response status")
            .extend(parts.extensions);
        let stream = stream::try_unfold(body.into_data_stream(), move |mut body| async move {
            let chunk = timeout_at(deadline, body.next()).await?.transpose()?;
            Ok::<_, anyhow::Error>(chunk.map(|chunk| (chunk, body)))
        });
        Ok(builder.body(Body::wrap_stream(stream))?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    #[tokio::test]
    async fn reset_stream_leaves_the_attested_connection_usable() {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let service = hyper::service::service_fn(
            |request: hyper::Request<hyper::body::Incoming>| async move {
                if request.uri().path() == "/reset" {
                    Err(std::io::Error::other("reset this stream"))
                } else {
                    Ok(hyper::Response::new(Body::from("ok")))
                }
            },
        );
        tokio::spawn(async move {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let client = PortalHttpClient::http2(Url::parse("https://portal/").unwrap(), client_io)
            .await
            .unwrap();
        let error = client.get("https://portal/reset").send().await.unwrap_err();
        assert!(!error.is::<PortalConnectionClosed>(), "{error}");
        let response = client.get("https://portal/status").send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), "ok");
    }

    #[tokio::test]
    async fn streams_large_multipart_and_gzip_bodies_and_fails_closed_on_disconnect() {
        // Store one valid gzip member per MiB. Both uploads use the same file.
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
        gzip.write_all(&vec![0; 1024 * 1024]).unwrap();
        let member = gzip.finish().unwrap();
        let mut file = tempfile::tempfile().unwrap();
        for _ in 0..200 {
            file.write_all(&member).unwrap();
        }
        let size = file.metadata().unwrap().len();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let service = hyper::service::service_fn(
                |request: hyper::Request<hyper::body::Incoming>| async move {
                    let mut body = request.into_body().into_data_stream();
                    let mut bytes = 0;
                    while let Some(chunk) = body.next().await {
                        bytes += chunk?.len();
                    }
                    Ok::<_, hyper::Error>(hyper::Response::new(Body::from(bytes.to_string())))
                },
            );
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .adaptive_window(true)
                .serve_connection(TokioIo::new(server_io), service)
                .await
        });
        let client = PortalHttpClient::http2(Url::parse("https://portal/").unwrap(), client_io)
            .await
            .unwrap();
        file.rewind().unwrap();
        let part = reqwest::multipart::Part::stream_with_length(
            tokio::fs::File::from_std(file.try_clone().unwrap()),
            size,
        );
        let form = reqwest::multipart::Form::new().part("atawl", part);
        let upload = client
            .post("https://portal/init")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={}", form.boundary()),
            )
            .body(Body::wrap_stream(form.into_stream()))
            .send();
        let (init, status) = tokio::join!(upload, client.get("https://portal/status").send());
        assert!(init.unwrap().text().await.unwrap().parse::<u64>().unwrap() > size);
        let status = status.unwrap();
        assert_eq!(status.url().as_str(), "https://portal/status");
        assert_eq!(status.text().await.unwrap(), "0");
        file.rewind().unwrap();
        let uploaded = client
            .post("https://portal/unmeasured-data/update")
            .header("content-type", "application/gzip")
            .body(tokio::fs::File::from_std(file))
            .send()
            .await
            .unwrap();
        assert_eq!(uploaded.text().await.unwrap(), size.to_string());
        server.abort();
        timeout(Duration::from_secs(3), async {
            while !client.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(client
            .post("https://portal/init")
            .send()
            .await
            .unwrap_err()
            .is::<PortalConnectionClosed>());
    }
}
