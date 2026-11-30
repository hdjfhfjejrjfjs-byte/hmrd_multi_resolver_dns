use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sing::CancelToken;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::Manager;
use crate::dns_wire::{DNS_HEADER_LEN, RCODE_SERVER_FAILURE, build_error_response};
use crate::error::MultiDnsError;

pub(crate) struct LocalListener {
    addr: SocketAddr,
    cancel: CancelToken,
}

impl LocalListener {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
    }
}

pub(crate) async fn bind_local_listener(
    mgr: &Arc<Manager>,
) -> Result<LocalListener, MultiDnsError> {
    let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let addr = udp.local_addr()?;
    let tcp = TcpListener::bind(addr).await?;
    let cancel = CancelToken::new();

    spawn_udp_relay_loop(udp, mgr.clone(), cancel.clone());
    spawn_tcp_resolve_loop(tcp, mgr.clone(), cancel.clone());

    Ok(LocalListener { addr, cancel })
}

fn spawn_udp_relay_loop(udp: Arc<UdpSocket>, mgr: Arc<Manager>, cancel: CancelToken) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, client_addr)) = res else { break };
                    if n < DNS_HEADER_LEN {
                        continue;
                    }
                    let udp_tx = udp.clone();
                    let _ = mgr.submit(&buf[..n], Box::new(move |resp| {
                        tokio::spawn(async move {
                            let _ = udp_tx.send_to(&resp, client_addr).await;
                        });
                    })).await;
                }
            }
        }
    });
}

fn spawn_tcp_resolve_loop(tcp: TcpListener, mgr: Arc<Manager>, cancel: CancelToken) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = tcp.accept() => {
                    let Ok((stream, _)) = res else { break };
                    let mgr_cl = mgr.clone();
                    let child = cancel.child();
                    tokio::spawn(async move {
                        handle_tcp_dns_conn(stream, mgr_cl, child).await;
                    });
                }
            }
        }
    });
}

async fn handle_tcp_dns_conn(mut stream: TcpStream, mgr: Arc<Manager>, cancel: CancelToken) {
    let mut len_buf = [0u8; 2];
    loop {
        let rd = tokio::select! {
            _ = cancel.cancelled() => return,
            r = stream.read_exact(&mut len_buf) => r,
        };
        if rd.is_err() {
            return;
        }
        let q_len = usize::from(u16::from_be_bytes(len_buf));
        if q_len < DNS_HEADER_LEN {
            return;
        }
        let mut query = vec![0u8; q_len];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }
        let resp = match mgr.resolve(&cancel, &query).await {
            Ok(r) => r,
            Err(_) => match build_error_response(&query, RCODE_SERVER_FAILURE) {
                Ok(err_r) => err_r,
                Err(_) => return,
            },
        };
        let Ok(resp_len) = u16::try_from(resp.len()) else {
            return;
        };
        let mut out = Vec::with_capacity(2 + resp.len());
        out.extend_from_slice(&resp_len.to_be_bytes());
        out.extend_from_slice(&resp);
        if stream.write_all(&out).await.is_err() || stream.flush().await.is_err() {
            return;
        }
    }
}

/// Optional standalone UDP/TCP DNS listener exposing a `Manager`.
pub struct Server {
    mgr: Arc<Manager>,
    addr: String,
    networks: Vec<String>,
    cancel: CancelToken,
    stopped: AtomicBool,
}

impl Server {
    pub fn new(mgr: Arc<Manager>, addr: String, networks: Vec<String>) -> Self {
        let nets = if networks.is_empty() {
            vec!["udp".to_string(), "tcp".to_string()]
        } else {
            networks
        };
        Self {
            mgr,
            addr,
            networks: nets,
            cancel: CancelToken::new(),
            stopped: AtomicBool::new(false),
        }
    }

    pub async fn listen_and_serve(&self) -> Result<(), MultiDnsError> {
        let mut handles = Vec::new();
        for net in &self.networks {
            match net.to_ascii_lowercase().as_str() {
                "udp" => {
                    let udp = Arc::new(UdpSocket::bind(&self.addr).await?);
                    let mgr = self.mgr.clone();
                    let cancel = self.cancel.clone();
                    handles.push(tokio::spawn(async move {
                        let mut buf = vec![0u8; 65535];
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                res = udp.recv_from(&mut buf) => {
                                    let Ok((n, peer)) = res else { break };
                                    if n < DNS_HEADER_LEN {
                                        continue;
                                    }
                                    let q = buf[..n].to_vec();
                                    let mgr_cl = mgr.clone();
                                    let udp_cl = udp.clone();
                                    let c_tok = cancel.child();
                                    tokio::spawn(async move {
                                        let out = match mgr_cl.resolve(&c_tok, &q).await {
                                            Ok(r) => r,
                                            Err(_) => match build_error_response(&q, RCODE_SERVER_FAILURE) {
                                                Ok(e) => e,
                                                Err(_) => return,
                                            },
                                        };
                                        let _ = udp_cl.send_to(&out, peer).await;
                                    });
                                }
                            }
                        }
                    }));
                }
                "tcp" => {
                    let tcp = TcpListener::bind(&self.addr).await?;
                    spawn_tcp_resolve_loop(tcp, self.mgr.clone(), self.cancel.clone());
                    let cancel = self.cancel.clone();
                    handles.push(tokio::spawn(async move {
                        cancel.cancelled().await;
                    }));
                }
                other => {
                    return Err(MultiDnsError::Config(format!(
                        "unsupported server network {other:?}"
                    )));
                }
            }
        }
        for h in handles {
            let _ = h.await;
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        if !self.stopped.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
        }
    }
}
