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

/// Maximum attempts to find a 127.0.0.1 port that is free for both UDP and TCP.
const LOCAL_PORT_ATTEMPTS: usize = 16;

/// Binds UDP and TCP on the same free `127.0.0.1` port.
///
/// The OS picks a free UDP port, but the same port number can still be refused for TCP
/// (e.g. held by another process or inside a Windows Hyper-V/WinNAT excluded TCP range).
/// Refused UDP sockets are kept open until the search finishes so the OS cannot hand the
/// same port back (`0309b48` parity).
async fn bind_local_with<FUdp, FutUdp, FTcp, FutTcp>(
    mut listen_udp: FUdp,
    mut listen_tcp: FTcp,
) -> Result<(UdpSocket, TcpListener, SocketAddr), MultiDnsError>
where
    FUdp: FnMut() -> FutUdp,
    FutUdp: std::future::Future<Output = std::io::Result<UdpSocket>>,
    FTcp: FnMut(SocketAddr) -> FutTcp,
    FutTcp: std::future::Future<Output = std::io::Result<TcpListener>>,
{
    let mut refused: Vec<UdpSocket> = Vec::new();
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..LOCAL_PORT_ATTEMPTS {
        let udp = listen_udp().await.map_err(|e| {
            MultiDnsError::Io(std::io::Error::new(
                e.kind(),
                format!("multidns: bind udp: {e}"),
            ))
        })?;
        let addr = udp.local_addr()?;
        match listen_tcp(addr).await {
            Ok(tcp) => {
                drop(refused);
                return Ok((udp, tcp, addr));
            }
            Err(e) => {
                refused.push(udp);
                last_err = Some(std::io::Error::new(
                    e.kind(),
                    format!("multidns: bind tcp on {addr}: {e}"),
                ));
            }
        }
    }
    drop(refused);
    let err = last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrInUse, "multidns: bind tcp failed")
    });
    Err(MultiDnsError::Io(std::io::Error::new(
        err.kind(),
        format!("{err} (no port free for both udp and tcp in {LOCAL_PORT_ATTEMPTS} tries)"),
    )))
}

pub(crate) async fn bind_local_listener(
    mgr: &Arc<Manager>,
) -> Result<LocalListener, MultiDnsError> {
    let (udp, tcp, addr) = bind_local_with(
        || UdpSocket::bind("127.0.0.1:0"),
        TcpListener::bind,
    )
    .await?;
    let udp = Arc::new(udp);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Mutex;

    #[tokio::test]
    async fn bind_local_skips_ports_refused_for_tcp() {
        let refused = Arc::new(Mutex::new(Vec::<SocketAddr>::new()));
        let refused_cl = refused.clone();
        let (_udp, _tcp, addr) = bind_local_with(
            || UdpSocket::bind("127.0.0.1:0"),
            move |candidate| {
                let refused_inner = refused_cl.clone();
                async move {
                    let should_refuse = {
                        let mut guard = refused_inner.lock().unwrap();
                        if guard.len() < 3 {
                            guard.push(candidate);
                            true
                        } else {
                            false
                        }
                    };
                    if should_refuse {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "bind: forbidden by its access permissions",
                        ))
                    } else {
                        TcpListener::bind(candidate).await
                    }
                }
            },
        )
        .await
        .expect("should bind after skipping 3 refused TCP ports");

        let refused_list = refused.lock().unwrap().clone();
        assert_eq!(refused_list.len(), 3);
        let mut seen = HashSet::new();
        seen.insert(addr);
        for r in refused_list {
            assert!(seen.insert(r), "port {r} was retried while still held");
        }
    }

    #[tokio::test]
    async fn bind_local_fails_after_attempt_limit() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let attempts_cl = attempts.clone();
        let err = bind_local_with(
            || UdpSocket::bind("127.0.0.1:0"),
            move |_| {
                let a = attempts_cl.clone();
                async move {
                    a.fetch_add(1, Ordering::Relaxed);
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "WSAEACCES",
                    ))
                }
            },
        )
        .await
        .expect_err("should fail when all 16 ports are refused");

        assert_eq!(attempts.load(Ordering::Relaxed), LOCAL_PORT_ATTEMPTS);
        assert!(
            err.to_string().contains("16 tries"),
            "unexpected error: {err}"
        );
    }
}
