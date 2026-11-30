use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use sing::tls::{TlsClientConnector, TlsClientOptions};
use sing::{CancelToken, Dialer, PacketBuf, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use url::Url;

use crate::dns_wire::{MIN_UDP_SIZE, inspect_dns_wire};
use crate::error::MultiDnsError;
use crate::options::{Protocol, ResolverConfig};

#[async_trait]
pub trait Upstream: Send + Sync + 'static {
    async fn exchange(
        &self,
        cancel: &CancelToken,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, MultiDnsError>;

    fn close(&self);
}

pub fn build_upstream(cfg: &ResolverConfig) -> Result<Arc<dyn Upstream>, MultiDnsError> {
    if cfg.address.trim().is_empty() {
        return Err(MultiDnsError::Config(
            "resolver address is required".to_string(),
        ));
    }
    let timeout = if cfg.timeout.is_zero() {
        Duration::from_secs(5)
    } else {
        cfg.timeout
    };
    match cfg.protocol {
        Protocol::Udp => Ok(Arc::new(UdpUpstream {
            address: cfg.address.clone(),
            dialer: cfg.dialer.clone(),
            default_timeout: timeout,
        })),
        Protocol::Tcp => Ok(Arc::new(StreamUpstream {
            address: cfg.address.clone(),
            dialer: cfg.dialer.clone(),
            tls_connector: None,
            default_timeout: timeout,
        })),
        Protocol::Dot => {
            let socks = Socksaddr::parse(&cfg.address);
            let tls: Arc<dyn TlsClientConnector> = match &cfg.tls_connector {
                Some(c) => c.clone(),
                None => TlsClientOptions {
                    server_name: socks.host_str(),
                    ..TlsClientOptions::default()
                }
                .build()
                .map_err(|e| MultiDnsError::Config(e.to_string()))?,
            };
            Ok(Arc::new(StreamUpstream {
                address: cfg.address.clone(),
                dialer: cfg.dialer.clone(),
                tls_connector: Some(tls),
                default_timeout: timeout,
            }))
        }
        Protocol::Doh => {
            let url = Url::parse(&cfg.address).map_err(|e| {
                MultiDnsError::Config(format!("invalid DoH endpoint {:?}: {e}", cfg.address))
            })?;
            if url.scheme() != "https" && url.scheme() != "http" {
                return Err(MultiDnsError::Config(format!(
                    "DoH endpoint must be http(s), got {:?}",
                    url.scheme()
                )));
            }
            Ok(Arc::new(DohUpstream {
                url,
                dialer: cfg.dialer.clone(),
                tls_connector: cfg.tls_connector.clone(),
                default_timeout: timeout,
                h2_pool: Mutex::new(None),
            }))
        }
    }
}

struct UdpUpstream {
    address: String,
    dialer: Option<Arc<dyn Dialer>>,
    default_timeout: Duration,
}

#[async_trait]
impl Upstream for UdpUpstream {
    async fn exchange(
        &self,
        cancel: &CancelToken,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, MultiDnsError> {
        let (_, opt_size) = inspect_dns_wire(query)?;
        let rx_cap = usize::from(opt_size.unwrap_or(0)).max(MIN_UDP_SIZE).max(4096);
        let eff_timeout = if timeout.is_zero() {
            self.default_timeout
        } else {
            timeout
        };
        let dest = Socksaddr::parse(&self.address);

        let fut = async {
            if let Some(d) = &self.dialer {
                let pconn = d.listen_packet(cancel, &dest).await?;
                let pkt = PacketBuf::from_slice_with_headroom(0, query, 0);
                pconn.write_packet(pkt, &dest).await?;
                let mut rbuf = PacketBuf::with_size(rx_cap);
                pconn.read_packet(&mut rbuf).await?;
                let out = rbuf.bytes().to_vec();
                inspect_dns_wire(&out)?;
                Ok(out)
            } else {
                let target_sa = tokio::net::lookup_host(&self.address)
                    .await?
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "unable to resolve UDP address")
                    })?;
                let bind_sa: std::net::SocketAddr = if target_sa.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                let sock = UdpSocket::bind(bind_sa).await?;
                sock.send_to(query, target_sa).await?;
                let mut buf = vec![0u8; rx_cap];
                let (n, _) = sock.recv_from(&mut buf).await?;
                buf.truncate(n);
                inspect_dns_wire(&buf)?;
                Ok(buf)
            }
        };

        tokio::select! {
            _ = cancel.cancelled() => Err(MultiDnsError::Canceled),
            res = tokio::time::timeout(eff_timeout, fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => Err(MultiDnsError::Timeout),
                }
            }
        }
    }

    fn close(&self) {}
}

struct StreamUpstream {
    address: String,
    dialer: Option<Arc<dyn Dialer>>,
    tls_connector: Option<Arc<dyn TlsClientConnector>>,
    default_timeout: Duration,
}

#[async_trait]
impl Upstream for StreamUpstream {
    async fn exchange(
        &self,
        cancel: &CancelToken,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, MultiDnsError> {
        inspect_dns_wire(query)?;
        let eff_timeout = if timeout.is_zero() {
            self.default_timeout
        } else {
            timeout
        };
        let dest = Socksaddr::parse(&self.address);

        let fut = async {
            let tcp: sing::BoxStream = if let Some(d) = &self.dialer {
                d.dial_stream(cancel, &dest).await?
            } else {
                let s = TcpStream::connect(&self.address).await?;
                Box::new(s)
            };
            let mut stream: sing::BoxStream = if let Some(tls) = &self.tls_connector {
                tls.connect(cancel, tcp).await?
            } else {
                tcp
            };

            let len = u16::try_from(query.len()).map_err(|_| {
                MultiDnsError::BadPacket("DNS TCP query exceeds u16".to_string())
            })?;
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(query);
            stream.write_all(&framed).await?;
            stream.flush().await?;

            let mut resp_len_buf = [0u8; 2];
            stream.read_exact(&mut resp_len_buf).await?;
            let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            inspect_dns_wire(&resp)?;
            Ok(resp)
        };

        tokio::select! {
            _ = cancel.cancelled() => Err(MultiDnsError::Canceled),
            res = tokio::time::timeout(eff_timeout, fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => Err(MultiDnsError::Timeout),
                }
            }
        }
    }

    fn close(&self) {}
}

struct DohUpstream {
    url: Url,
    dialer: Option<Arc<dyn Dialer>>,
    tls_connector: Option<Arc<dyn TlsClientConnector>>,
    default_timeout: Duration,
    h2_pool: Mutex<Option<h2::client::SendRequest<Bytes>>>,
}

#[async_trait]
impl Upstream for DohUpstream {
    async fn exchange(
        &self,
        cancel: &CancelToken,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, MultiDnsError> {
        inspect_dns_wire(query)?;
        let eff_timeout = if timeout.is_zero() {
            self.default_timeout
        } else {
            timeout
        };
        let fut = self.do_exchange(cancel, query);
        tokio::select! {
            _ = cancel.cancelled() => Err(MultiDnsError::Canceled),
            res = tokio::time::timeout(eff_timeout, fut) => {
                match res {
                    Ok(r) => r,
                    Err(_) => Err(MultiDnsError::Timeout),
                }
            }
        }
    }

    fn close(&self) {
        *self.h2_pool.lock() = None;
    }
}

impl DohUpstream {
    async fn do_exchange(
        &self,
        cancel: &CancelToken,
        query: &[u8],
    ) -> Result<Vec<u8>, MultiDnsError> {
        let is_https = self.url.scheme() == "https";
        let host = self
            .url
            .host_str()
            .ok_or_else(|| MultiDnsError::Config("missing DoH host".to_string()))?;
        let port = self.url.port().unwrap_or(if is_https { 443 } else { 80 });
        let authority = match self.url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let mut path_pq = self.url.path().to_string();
        if path_pq.is_empty() {
            path_pq.push('/');
        }
        if let Some(q) = self.url.query() {
            path_pq.push('?');
            path_pq.push_str(q);
        }

        let pooled = self.h2_pool.lock().clone();
        if let Some(sr) = pooled
            && let Ok(mut ready_sr) = sr.ready().await
        {
            let uri = format!("{}://{authority}{path_pq}", self.url.scheme());
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(uri)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .body(())
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            if let Ok((resp_fut, mut send_body)) = ready_sr.send_request(req, false) {
                let _ = send_body.send_data(Bytes::copy_from_slice(query), true);
                if let Ok(resp) = resp_fut.await {
                    return decode_doh_h2_response(resp).await;
                }
            }
            *self.h2_pool.lock() = None;
        }

        let addr_str = format!("{host}:{port}");
        let dest = Socksaddr::parse(&addr_str);
        let tcp: sing::BoxStream = if let Some(d) = &self.dialer {
            d.dial_stream(cancel, &dest).await?
        } else {
            let s = TcpStream::connect(&addr_str).await?;
            Box::new(s)
        };

        let (stream, is_h2): (sing::BoxStream, bool) = if is_https {
            let connector: Arc<dyn TlsClientConnector> = match &self.tls_connector {
                Some(c) => {
                    if c.alpn_protocols().is_empty() {
                        c.with_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                    } else {
                        c.clone()
                    }
                }
                None => TlsClientOptions {
                    server_name: host.to_string(),
                    alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                    ..TlsClientOptions::default()
                }
                .build()?,
            };
            let tls_s = connector.connect(cancel, tcp).await?;
            let h2_neg = tls_s
                .connection_state()
                .alpn_protocol
                .as_deref()
                .is_some_and(|p| p == b"h2");
            (tls_s, h2_neg)
        } else {
            (tcp, false)
        };

        if is_h2 {
            let (mut sr, driver) = h2::client::handshake(stream)
                .await
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            tokio::spawn(async move {
                let _ = driver.await;
            });
            *self.h2_pool.lock() = Some(sr.clone());
            sr = sr
                .ready()
                .await
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            let uri = format!("{}://{authority}{path_pq}", self.url.scheme());
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(uri)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .body(())
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            let (resp_fut, mut send_body) = sr
                .send_request(req, false)
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            send_body
                .send_data(Bytes::copy_from_slice(query), true)
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            let resp = resp_fut
                .await
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            decode_doh_h2_response(resp).await
        } else {
            let io = TokioIo::new(stream);
            let (mut sender, driver) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            tokio::spawn(async move {
                let _ = driver.await;
            });
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri(path_pq)
                .header(http::header::HOST, authority)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .header(http::header::ACCEPT, "application/dns-message")
                .header(http::header::CONTENT_LENGTH, query.len())
                .body(Full::new(Bytes::copy_from_slice(query)))
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            let status = resp.status().as_u16();
            let collected = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
            check_doh_status_and_body(status, &collected.to_bytes())
        }
    }
}

async fn decode_doh_h2_response(
    resp: http::Response<h2::RecvStream>,
) -> Result<Vec<u8>, MultiDnsError> {
    let status = resp.status().as_u16();
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let b = chunk.map_err(|e| MultiDnsError::Io(io::Error::other(e)))?;
        if out.len() + b.len() <= 65535 {
            out.extend_from_slice(&b);
        }
        let _ = body.flow_control().release_capacity(b.len());
    }
    check_doh_status_and_body(status, &out)
}

fn check_doh_status_and_body(status: u16, body: &[u8]) -> Result<Vec<u8>, MultiDnsError> {
    if status == 429 {
        return Err(MultiDnsError::RateLimited(status));
    }
    if status >= 500 {
        return Err(MultiDnsError::ServerError(status));
    }
    if status != 200 {
        return Err(MultiDnsError::Io(io::Error::other(format!(
            "doh: unexpected status {status}"
        ))));
    }
    inspect_dns_wire(body)?;
    Ok(body.to_vec())
}
