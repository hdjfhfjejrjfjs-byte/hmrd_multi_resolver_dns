#![forbid(unsafe_code)]

pub mod dns_wire;
pub mod error;
pub mod health;
pub mod options;
pub mod packetconn;
pub mod pool;
pub mod ratelimit;
pub mod relay;
pub mod server;
pub mod upstream;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use parking_lot::Mutex;
use rand::RngCore;
use sing::CancelToken;

pub use dns_wire::{
    DNS_HEADER_LEN, RCODE_FORMAT_ERROR, RCODE_NAME_ERROR, RCODE_NOT_IMPLEMENTED, RCODE_REFUSED,
    RCODE_SERVER_FAILURE, RCODE_SUCCESS, build_error_response, default_probe_query,
    inspect_dns_wire, query_id, set_query_id, wire_rcode,
};
pub use error::MultiDnsError;
pub use health::HealthState;
pub use options::{
    LbStrategy, Options, Protocol, ResolverConfig, ResolverInfo, ResolverStat, parse_resolver_url,
    validate_resolver,
};
pub use packetconn::PoolPacketConn;
pub use relay::DeliverCallback;
pub use server::Server;

use health::{FailKind, ResolverState, classify};
use pool::Pool;
use relay::{Dgram, Relay};
use server::{LocalListener, bind_local_listener};
use upstream::build_upstream;

/// Top-level multi-resolver orchestrator (`hmrd_multi_resolver_dns.Manager` parity).
pub struct Manager {
    opts: Arc<Options>,
    pool: Arc<Pool>,
    relay: Arc<Relay>,
    closed: AtomicBool,
    id_seq: AtomicU64,
    probe_cancel: CancelToken,
    local: Mutex<Option<LocalListener>>,
    epoch: Instant,
}

impl Manager {
    pub fn new(mut opts: Options) -> Arc<Self> {
        opts.apply_defaults();
        let opts = Arc::new(opts);
        let epoch = Instant::now();
        let pool = Pool::new(opts.clone());
        let relay = Relay::new(pool.clone(), opts.clone(), epoch);
        Arc::new(Self {
            opts,
            pool,
            relay,
            closed: AtomicBool::new(false),
            id_seq: AtomicU64::new(0),
            probe_cancel: CancelToken::new(),
            local: Mutex::new(None),
            epoch,
        })
    }

    pub async fn start_local(opts: Options) -> Result<(Arc<Self>, SocketAddr), MultiDnsError> {
        let mgr = Self::new(opts);
        let local = bind_local_listener(&mgr).await?;
        let addr = local.addr();
        *mgr.local.lock() = Some(local);
        Ok((mgr, addr))
    }

    pub fn add_resolver(&self, mut cfg: ResolverConfig) -> Result<String, MultiDnsError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(MultiDnsError::Closed);
        }
        if cfg.name.is_empty() {
            cfg.name = format!("{}://{}", cfg.protocol, cfg.address);
        }
        if cfg.timeout.is_zero() {
            cfg.timeout = self.opts.default_resolver_timeout;
        }
        let up = build_upstream(&cfg)?;
        let id = format!("r-{}", self.id_seq.fetch_add(1, Ordering::Relaxed) + 1);
        let rs = ResolverState::new(
            id.clone(),
            cfg.clone(),
            up,
            self.opts.clone(),
            self.epoch,
        );
        if cfg.protocol == Protocol::Udp {
            *rs.dgram.lock() = Some(Dgram::new(&rs, &self.relay));
        }
        self.pool.add(rs.clone());
        self.start_probe(rs);
        Ok(id)
    }

    pub fn add_resolver_url(&self, url_str: &str) -> Result<String, MultiDnsError> {
        let cfg = parse_resolver_url(url_str)?;
        self.add_resolver(cfg)
    }

    pub fn remove_resolver(&self, id: &str) -> Result<(), MultiDnsError> {
        let rs = self
            .pool
            .remove(id)
            .ok_or_else(|| MultiDnsError::Config(format!("resolver {id:?} not found")))?;
        rs.cancel_probe();
        if let Some(dg) = rs.dgram.lock().take() {
            dg.close();
        }
        rs.up.close();
        Ok(())
    }

    pub fn resolvers(&self) -> Vec<ResolverInfo> {
        self.pool.snapshot().into_iter().map(|r| r.info()).collect()
    }

    pub fn stats(&self) -> Vec<ResolverStat> {
        self.pool
            .snapshot()
            .into_iter()
            .map(|r| r.snapshot())
            .collect()
    }

    pub async fn resolve(
        &self,
        cancel: &CancelToken,
        query: &[u8],
    ) -> Result<Vec<u8>, MultiDnsError> {
        self.pool
            .resolve(cancel, query, self.opts.default_deadline)
            .await
    }

    pub async fn submit(
        &self,
        wire: &[u8],
        deliver: DeliverCallback,
    ) -> Result<(), MultiDnsError> {
        self.relay.submit(wire, deliver).await
    }

    pub fn packet_conn(&self) -> Arc<PoolPacketConn> {
        PoolPacketConn::new(self.relay.clone())
    }

    pub fn new_server(self: &Arc<Self>, addr: &str, networks: Vec<String>) -> Server {
        Server::new(self.clone(), addr.to_string(), networks)
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            if let Some(loc) = self.local.lock().take() {
                loc.shutdown();
            }
            self.probe_cancel.cancel();
            self.relay.close();
            for r in self.pool.snapshot() {
                r.cancel_probe();
                r.up.close();
            }
        }
    }

    fn start_probe(&self, rs: Arc<ResolverState>) {
        let tok = self.probe_cancel.child();
        rs.set_probe_cancel(tok.clone());
        let interval = self.opts.probe_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = tok.cancelled() => break,
                    _ = ticker.tick() => {
                        if rs.current_state() != HealthState::Down {
                            continue;
                        }
                        let mut q = rs.failing_query().unwrap_or_else(default_probe_query);
                        let id = (rand::thread_rng().next_u32() & 0xffff) as u16;
                        set_query_id(&mut q, id);
                        let start = Instant::now();
                        let res = rs.up.exchange(&tok, &q, rs.cfg.timeout).await;
                        let latency = start.elapsed();
                        let kind = match &res {
                            Ok(resp) => classify(Some(resp), None),
                            Err(e) => classify(None, Some(e)),
                        };
                        if kind == FailKind::None {
                            rs.mark_recovered(latency);
                        }
                    }
                }
            }
        });
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use sing::AsyncPacketConn;
    use tokio::net::UdpSocket;

    use super::*;

    fn make_a_response(query: &[u8], ip: [u8; 4], rcode: u8) -> Vec<u8> {
        let (q_end, _) = inspect_dns_wire(query).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&query[0..2]);
        out.push(0x81); // QR=1, RD=1
        out.push(0x80 | (rcode & 0x0f));
        out.extend_from_slice(&query[4..6]);
        if rcode == RCODE_SUCCESS {
            out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // AN=1
            out.extend_from_slice(&query[DNS_HEADER_LEN..q_end]);
            out.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME
            out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE A, CLASS IN
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip);
        } else {
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            out.extend_from_slice(&query[DNS_HEADER_LEN..q_end]);
        }
        out
    }

    #[test]
    fn test_url_parsing_and_validation() {
        let u1 = parse_resolver_url("1.1.1.1").unwrap();
        assert_eq!(u1.protocol, Protocol::Udp);
        assert_eq!(u1.address, "1.1.1.1:53");

        let u2 = parse_resolver_url("dot://dns.quad9.net").unwrap();
        assert_eq!(u2.protocol, Protocol::Dot);
        assert_eq!(u2.address, "dns.quad9.net:853");

        let u3 = parse_resolver_url("doh://cloudflare-dns.com/dns-query").unwrap();
        assert_eq!(u3.protocol, Protocol::Doh);
        assert_eq!(u3.address, "https://cloudflare-dns.com/dns-query");

        validate_resolver("8.8.8.8:53").unwrap();
        validate_resolver("https://dns.google/dns-query").unwrap();
    }

    #[tokio::test]
    async fn test_start_local_failover_hedging_aimd_and_packetconn() {
        // Upstream 1: always REFUSED (triggers AIMD rate-limit & immediate retry on Upstream 2)
        let up1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let up1_addr = up1.local_addr().unwrap();
        let up1_hits = Arc::new(AtomicUsize::new(0));
        {
            let sock = up1.clone();
            let hits = up1_hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    hits.fetch_add(1, Ordering::Relaxed);
                    let resp = make_a_response(&buf[..n], [0, 0, 0, 0], RCODE_REFUSED);
                    let _ = sock.send_to(&resp, peer).await;
                }
            });
        }

        // Upstream 2: healthy responder returning 93.184.216.34
        let up2 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let up2_addr = up2.local_addr().unwrap();
        {
            let sock = up2.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                    let resp = make_a_response(&buf[..n], [93, 184, 216, 34], RCODE_SUCCESS);
                    let _ = sock.send_to(&resp, peer).await;
                }
            });
        }

        let (mgr, local_addr) = Manager::start_local(Options {
            load_balance: LbStrategy::RoundRobin,
            default_resolver_timeout: Duration::from_millis(300),
            probe_interval: Duration::from_millis(200),
            ..Options::default()
        })
        .await
        .unwrap();

        mgr.add_resolver_url(&up1_addr.to_string()).unwrap();
        mgr.add_resolver_url(&up2_addr.to_string()).unwrap();

        // 1. Test UDP StartLocal relay failover
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut q = default_probe_query();
        set_query_id(&mut q, 0x4242);
        cli_udp.send_to(&q, local_addr).await.unwrap();
        let mut rbuf = [0u8; 4096];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), cli_udp.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(query_id(&rbuf[..rn]), Some(0x4242));
        assert_eq!(wire_rcode(&rbuf[..rn]), Some(RCODE_SUCCESS));
        assert_eq!(&rbuf[rn - 4..rn], &[93, 184, 216, 34]);

        // 2. Test PoolPacketConn (`AsyncPacketConn` surface)
        let pconn = mgr.packet_conn();
        let mut q2 = default_probe_query();
        set_query_id(&mut q2, 0x9988);
        pconn
            .write_packet(
                sing::PacketBuf::from_slice_with_headroom(0, &q2, 0),
                &sing::Socksaddr::parse("127.0.0.1:53"),
            )
            .await
            .unwrap();
        let mut out_pkt = sing::PacketBuf::with_size(4096);
        pconn.read_packet(&mut out_pkt).await.unwrap();
        assert_eq!(query_id(out_pkt.bytes()), Some(0x9988));
        assert_eq!(wire_rcode(out_pkt.bytes()), Some(RCODE_SUCCESS));

        let stats = mgr.stats();
        assert_eq!(stats.len(), 2);
        assert!(up1_hits.load(Ordering::Relaxed) >= 1);
        assert_eq!(stats[0].state, "rate_limited");
        assert!(stats[1].valid_count >= 1);

        pconn.close().await.unwrap();
        mgr.close();
    }
}
