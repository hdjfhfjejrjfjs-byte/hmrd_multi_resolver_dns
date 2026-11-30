use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::RngCore;
use rand::seq::SliceRandom;
use sing::{ArcPacketConn, CancelToken, PacketBuf, Socksaddr};
use tokio::net::UdpSocket;

use crate::dns_wire::{
    DNS_HEADER_LEN, RCODE_NAME_ERROR, RCODE_REFUSED, RCODE_SERVER_FAILURE, RCODE_SUCCESS,
    build_error_response, query_id, set_query_id, wire_rcode,
};
use crate::error::MultiDnsError;
use crate::health::{FailKind, HealthState, ResolverState, best_latency, classify};
use crate::options::{LbStrategy, Options};
use crate::pool::{Pool, rotate_slice, shuffle_weighted, sort_by_latency};

const EXPLORE_INTERVAL: Duration = Duration::from_secs(5);

pub type DeliverCallback = Box<dyn FnOnce(Vec<u8>) + Send + 'static>;

struct Flight {
    wire: Vec<u8>,
    orig_id: u16,
    created: Instant,
    deadline: Instant,
    state: Mutex<FlightState>,
}

struct FlightState {
    deliver: Option<DeliverCallback>,
    attempts: usize,
    outstanding: usize,
    tried_ids: Vec<String>,
    done: bool,
    last_resp: Option<Vec<u8>>,
}

impl Flight {
    fn has_tried(&self, id: &str) -> bool {
        self.state.lock().tried_ids.iter().any(|t| t == id)
    }
}

pub struct Attempt {
    flight: Arc<Flight>,
    rs: Arc<ResolverState>,
    sent: Instant,
    timeout: Duration,
    hedge_after: Duration,
    hedged: AtomicBool,
    probe: bool,
    over_cap: bool,
}

pub struct Relay {
    pool: Arc<Pool>,
    opts: Arc<Options>,
    cancel: CancelToken,
    started: AtomicBool,
    closed: AtomicBool,
    waiting: Mutex<Vec<Arc<Flight>>>,
    rr: AtomicUsize,
    epoch: Instant,
}

impl Relay {
    pub fn new(pool: Arc<Pool>, opts: Arc<Options>, epoch: Instant) -> Arc<Self> {
        Arc::new(Self {
            pool,
            opts,
            cancel: CancelToken::new(),
            started: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            waiting: Mutex::new(Vec::new()),
            rr: AtomicUsize::new(0),
            epoch,
        })
    }

    fn ensure_started(self: &Arc<Self>) {
        if !self.started.swap(true, Ordering::AcqRel) {
            let r = self.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(r.opts.relay_tick);
                loop {
                    tokio::select! {
                        _ = r.cancel.cancelled() => break,
                        _ = ticker.tick() => {
                            r.sweep(Instant::now()).await;
                        }
                    }
                }
            });
        }
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.cancel.cancel();
            for rs in self.pool.snapshot() {
                if let Some(dg) = rs.dgram.lock().take() {
                    dg.close();
                }
            }
        }
    }

    pub async fn submit(
        self: &Arc<Self>,
        wire: &[u8],
        deliver: DeliverCallback,
    ) -> Result<(), MultiDnsError> {
        if wire.len() < DNS_HEADER_LEN {
            return Err(MultiDnsError::ShortPacket);
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(MultiDnsError::Closed);
        }
        self.ensure_started();
        let now = Instant::now();
        let orig_id = query_id(wire).unwrap_or(0);
        let f = Arc::new(Flight {
            wire: wire.to_vec(),
            orig_id,
            created: now,
            deadline: now + self.opts.default_deadline,
            state: Mutex::new(FlightState {
                deliver: Some(deliver),
                attempts: 0,
                outstanding: 0,
                tried_ids: Vec::new(),
                done: false,
                last_resp: None,
            }),
        });
        self.dispatch(f, now).await;
        Ok(())
    }

    async fn dispatch(self: &Arc<Self>, f: Arc<Flight>, now: Instant) {
        let mut pick_res = self.pick(&f, now, false);
        if pick_res.is_none() {
            if self.opts.fail_fast || self.opts.pacing_max_wait.is_none() {
                self.fail(&f);
                return;
            }
            if let Some(wait_max) = self.opts.pacing_max_wait
                && !wait_max.is_zero()
                && self.has_eligible(&f)
            {
                self.waiting.lock().push(f);
                return;
            }
            pick_res = self.pick(&f, now, true);
        }

        let Some((rs, over_cap)) = pick_res else {
            self.fail(&f);
            return;
        };

        self.send_attempt(f.clone(), rs, now, false, over_cap).await;

        let extra = self.spread().saturating_sub(1);
        for _ in 0..extra {
            if let Some((other, _)) = self.pick(&f, now, false) {
                self.send_attempt(f.clone(), other, now, false, false).await;
            } else {
                break;
            }
        }

        self.probe_down(&f, now).await;
    }

    fn spread(&self) -> usize {
        if self.opts.spread_count < 0 {
            self.pool.snapshot().len().max(1)
        } else if self.opts.spread_count == 0 {
            1
        } else {
            self.opts.spread_count as usize
        }
    }

    async fn probe_down(self: &Arc<Self>, f: &Arc<Flight>, now: Instant) {
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let interval_ns = self.opts.relay_probe_interval.as_nanos() as u64;
        for rs in self.pool.snapshot() {
            if rs.current_state() != HealthState::Down || f.has_tried(&rs.id) {
                continue;
            }
            let last = rs.last_probe_ns.load(Ordering::Relaxed);
            if last != 0 && now_ns.saturating_sub(last) < interval_ns {
                continue;
            }
            if rs
                .last_probe_ns
                .compare_exchange(last, now_ns.max(1), Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            self.send_attempt(f.clone(), rs, now, true, true).await;
        }
    }

    fn has_eligible(&self, f: &Flight) -> bool {
        self.pool
            .snapshot()
            .into_iter()
            .any(|rs| rs.current_state() != HealthState::Down && !f.has_tried(&rs.id))
    }

    fn pick(
        &self,
        f: &Flight,
        now: Instant,
        force: bool,
    ) -> Option<(Arc<ResolverState>, bool)> {
        let all = self.pool.snapshot();
        let mut eligible: Vec<Arc<ResolverState>> = all
            .iter()
            .filter(|rs| rs.current_state() != HealthState::Down && !f.has_tried(&rs.id))
            .cloned()
            .collect();
        if eligible.is_empty() {
            if !force {
                return None;
            }
            eligible = all
                .into_iter()
                .filter(|rs| !f.has_tried(&rs.id))
                .collect();
            if eligible.is_empty() {
                return None;
            }
        }

        if self.opts.load_balance == LbStrategy::Auto {
            return self.pick_auto(eligible, now, force);
        }

        let ordered = self.order(eligible);
        for rs in &ordered {
            if rs.bucket.try_acquire(now) {
                return Some((rs.clone(), false));
            }
        }
        if force {
            Some((ordered[0].clone(), true))
        } else {
            None
        }
    }

    fn pick_auto(
        &self,
        eligible: Vec<Arc<ResolverState>>,
        now: Instant,
        force: bool,
    ) -> Option<(Arc<ResolverState>, bool)> {
        let unmeasured = best_latency(&eligible);
        let mut ready: Vec<Arc<ResolverState>> = eligible
            .iter()
            .filter(|rs| rs.bucket.available(now))
            .cloned()
            .collect();
        ready.shuffle(&mut rand::thread_rng());

        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        let explore_ns = EXPLORE_INTERVAL.as_nanos() as u64;
        for rs in &ready {
            let last = rs.last_send_ns.load(Ordering::Relaxed);
            if last != 0 && now_ns.saturating_sub(last) > explore_ns && rs.bucket.try_acquire(now) {
                return Some((rs.clone(), false));
            }
        }

        while !ready.is_empty() {
            let mut best_idx = 0usize;
            let mut best_cost = ready[0].cost(unmeasured);
            for (i, rs) in ready.iter().enumerate().skip(1) {
                let c = rs.cost(unmeasured);
                if c < best_cost {
                    best_idx = i;
                    best_cost = c;
                }
            }
            if ready[best_idx].bucket.try_acquire(now) {
                return Some((ready.swap_remove(best_idx), false));
            }
            ready.swap_remove(best_idx);
        }

        if !force {
            return None;
        }

        let mut best = eligible[0].clone();
        for rs in eligible.into_iter().skip(1) {
            if overflow_better(&rs, &best, now, unmeasured) {
                best = rs;
            }
        }
        let over = !best.bucket.try_acquire(now);
        Some((best, over))
    }

    fn order(&self, mut eligible: Vec<Arc<ResolverState>>) -> Vec<Arc<ResolverState>> {
        match self.opts.load_balance {
            LbStrategy::LowestLatency => sort_by_latency(&mut eligible),
            LbStrategy::Weighted => shuffle_weighted(&mut eligible),
            _ => {
                let shift = self.rr.fetch_add(1, Ordering::Relaxed) + 1;
                rotate_slice(&mut eligible, shift);
            }
        }
        eligible
    }

    async fn send_attempt(
        self: &Arc<Self>,
        f: Arc<Flight>,
        rs: Arc<ResolverState>,
        now: Instant,
        probe: bool,
        over_cap: bool,
    ) {
        let att = Arc::new(Attempt {
            flight: f.clone(),
            rs: rs.clone(),
            sent: now,
            timeout: rs.attempt_timeout(),
            hedge_after: rs.hedge_delay(),
            hedged: AtomicBool::new(false),
            probe,
            over_cap: over_cap || probe,
        });

        let wire = {
            let mut st = f.state.lock();
            st.outstanding += 1;
            if !probe {
                st.attempts += 1;
            }
            st.tried_ids.push(rs.id.clone());
            f.wire.clone()
        };

        rs.inflight.fetch_add(1, Ordering::Relaxed);
        rs.sent.fetch_add(1, Ordering::Relaxed);
        let now_ns = self.epoch.elapsed().as_nanos() as u64;
        rs.last_send_ns.store(now_ns.max(1), Ordering::Relaxed);

        let dg_opt = rs.dgram.lock().clone();
        if let Some(dg) = dg_opt {
            if let Err(e) = dg.send(att.clone(), wire).await {
                self.complete(att, None, Some(e));
            }
            return;
        }

        let relay = self.clone();
        tokio::spawn(async move {
            let res = rs.up.exchange(&relay.cancel, &wire, att.timeout).await;
            if relay.closed.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => relay.complete(att, Some(resp), None),
                Err(e) => relay.complete(att, None, Some(e)),
            }
        });
    }

    pub fn complete_from_dgram(
        self: &Arc<Self>,
        att: Arc<Attempt>,
        resp: Option<Vec<u8>>,
        err: Option<MultiDnsError>,
    ) {
        self.complete(att, resp, err);
    }

    fn complete(
        self: &Arc<Self>,
        att: Arc<Attempt>,
        resp: Option<Vec<u8>>,
        err: Option<MultiDnsError>,
    ) {
        let now = Instant::now();
        att.rs.inflight.fetch_sub(1, Ordering::Relaxed);

        let kind = if let Some(ref e) = err {
            let k = classify(None, Some(e));
            if k == FailKind::BadResponse {
                FailKind::Network
            } else {
                k
            }
        } else if let Some(ref w) = resp {
            if w.len() < DNS_HEADER_LEN {
                FailKind::BadResponse
            } else {
                match wire_rcode(w).unwrap_or(2) {
                    RCODE_SUCCESS | RCODE_NAME_ERROR => FailKind::None,
                    RCODE_REFUSED | RCODE_SERVER_FAILURE => FailKind::RateLimit,
                    _ => FailKind::Other,
                }
            }
        } else {
            FailKind::Network
        };

        att.rs.record_outcome(
            now,
            kind,
            now.saturating_duration_since(att.sent),
            None,
            !att.over_cap,
        );

        let f = &att.flight;
        let (deliver_cb, can_retry, outstanding) = {
            let mut st = f.state.lock();
            st.outstanding = st.outstanding.saturating_sub(1);
            if st.done {
                return;
            }
            if (kind == FailKind::None || kind == FailKind::Other)
                && let Some(mut r) = resp
            {
                st.done = true;
                set_query_id(&mut r, f.orig_id);
                if let Some(cb) = st.deliver.take() {
                    drop(st);
                    cb(r);
                }
                return;
            }
            if kind == FailKind::RateLimit
                && let Some(r) = resp
            {
                st.last_resp = Some(r);
            }
            let retry = st.attempts < self.opts.max_attempts && now < f.deadline;
            (None::<DeliverCallback>, retry, st.outstanding)
        };
        let _ = deliver_cb;

        if can_retry {
            if let Some((next_rs, _)) = self.pick(f, now, false) {
                let relay = self.clone();
                let f_cl = f.clone();
                tokio::spawn(async move {
                    relay.send_attempt(f_cl, next_rs, now, false, false).await;
                });
                return;
            }
            if outstanding == 0
                && !self.opts.fail_fast
                && self.opts.pacing_max_wait.is_some_and(|d| !d.is_zero())
                && self.has_eligible(f)
            {
                self.waiting.lock().push(f.clone());
                return;
            }
        }

        if outstanding == 0 {
            self.fail(f);
        }
    }

    fn fail(&self, f: &Arc<Flight>) {
        let (cb, mut resp_opt) = {
            let mut st = f.state.lock();
            if st.done {
                return;
            }
            st.done = true;
            (st.deliver.take(), st.last_resp.take())
        };
        let Some(deliver) = cb else {
            return;
        };
        if resp_opt.is_none() {
            resp_opt = build_error_response(&f.wire, RCODE_SERVER_FAILURE).ok();
        }
        if let Some(mut r) = resp_opt {
            set_query_id(&mut r, f.orig_id);
            deliver(r);
        }
    }

    async fn sweep(self: &Arc<Self>, now: Instant) {
        let mut expired = Vec::new();
        let mut hedges = Vec::new();
        for rs in self.pool.snapshot() {
            let dg = rs.dgram.lock().clone();
            if let Some(d) = dg {
                let (e, h) = d.scan(now);
                expired.extend(e);
                hedges.extend(h);
            }
        }
        for a in expired {
            self.complete(a, None, Some(MultiDnsError::Timeout));
        }
        for a in hedges {
            self.hedge(&a.flight, now).await;
        }

        let queued = std::mem::take(&mut *self.waiting.lock());
        let mut still = Vec::new();
        for f in queued {
            if f.state.lock().done {
                continue;
            }
            if now >= f.deadline {
                self.fail(&f);
                continue;
            }
            let max_wait = self.opts.pacing_max_wait.unwrap_or(Duration::ZERO);
            let force = now.saturating_duration_since(f.created) >= max_wait;
            if let Some((rs, over)) = self.pick(&f, now, force) {
                self.send_attempt(f, rs, now, false, over).await;
            } else if force {
                self.fail(&f);
            } else {
                still.push(f);
            }
        }
        if !still.is_empty() {
            let mut g = self.waiting.lock();
            still.append(&mut *g);
            *g = still;
        }
    }

    async fn hedge(self: &Arc<Self>, f: &Arc<Flight>, now: Instant) {
        let ok = {
            let st = f.state.lock();
            !st.done
                && st.outstanding < self.opts.max_in_flight
                && st.attempts < self.opts.max_attempts
                && now < f.deadline
        };
        if !ok {
            return;
        }
        if let Some((rs, _)) = self.pick(f, now, false) {
            self.send_attempt(f.clone(), rs, now, false, false).await;
        }
    }
}

fn overflow_better(
    a: &ResolverState,
    b: &ResolverState,
    now: Instant,
    unmeasured: Duration,
) -> bool {
    let ra = a.reject_rate();
    let rb = b.reject_rate();
    if ra + 0.05 < rb {
        return true;
    }
    if rb + 0.05 < ra {
        return false;
    }
    let la = a.bucket.level(now);
    let lb = b.bucket.level(now);
    if (la - lb).abs() > f64::EPSILON {
        return la > lb;
    }
    a.cost(unmeasured) < b.cost(unmeasured)
}

enum DgramSocket {
    Udp(Arc<UdpSocket>),
    Custom(ArcPacketConn, Socksaddr),
}

struct DgramInner {
    sock: Option<DgramSocket>,
    next_id: u16,
    pending: HashMap<u16, Arc<Attempt>>,
    closed: bool,
}

/// Persistent multiplexed UDP socket per resolver, rewriting 16-bit DNS transaction IDs.
pub struct Dgram {
    rs: Weak<ResolverState>,
    relay: Weak<Relay>,
    inner: Mutex<DgramInner>,
    cancel: CancelToken,
}

impl Dgram {
    pub fn new(rs: &Arc<ResolverState>, relay: &Arc<Relay>) -> Arc<Self> {
        let next_id = (rand::thread_rng().next_u32() & 0xffff) as u16;
        Arc::new(Self {
            rs: Arc::downgrade(rs),
            relay: Arc::downgrade(relay),
            inner: Mutex::new(DgramInner {
                sock: None,
                next_id,
                pending: HashMap::new(),
                closed: false,
            }),
            cancel: CancelToken::new(),
        })
    }

    async fn ensure_socket(self: &Arc<Self>) -> Result<DgramSocket, MultiDnsError> {
        {
            let g = self.inner.lock();
            if g.closed {
                return Err(MultiDnsError::Closed);
            }
            if let Some(ref s) = g.sock {
                return Ok(match s {
                    DgramSocket::Udp(u) => DgramSocket::Udp(u.clone()),
                    DgramSocket::Custom(c, d) => DgramSocket::Custom(c.clone(), d.clone()),
                });
            }
        }

        let Some(rs) = self.rs.upgrade() else {
            return Err(MultiDnsError::Closed);
        };

        let built = if let Some(ref d) = rs.cfg.dialer {
            let dest = Socksaddr::parse(&rs.cfg.address);
            let pconn = d.listen_packet(&self.cancel, &dest).await?;
            DgramSocket::Custom(pconn, dest)
        } else {
            let target = tokio::net::lookup_host(&rs.cfg.address)
                .await?
                .next()
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "invalid UDP address")
                })?;
            let bind_sa: std::net::SocketAddr = if target.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let sock = UdpSocket::bind(bind_sa).await?;
            sock.connect(target).await?;
            DgramSocket::Udp(Arc::new(sock))
        };

        let ret = match &built {
            DgramSocket::Udp(u) => DgramSocket::Udp(u.clone()),
            DgramSocket::Custom(c, d) => DgramSocket::Custom(c.clone(), d.clone()),
        };

        {
            let mut g = self.inner.lock();
            if g.closed {
                return Err(MultiDnsError::Closed);
            }
            g.sock = Some(built);
        }

        let dg_rx = self.clone();
        let sock_rx = match &ret {
            DgramSocket::Udp(u) => DgramSocket::Udp(u.clone()),
            DgramSocket::Custom(c, d) => DgramSocket::Custom(c.clone(), d.clone()),
        };
        tokio::spawn(async move {
            dg_rx.read_loop(sock_rx).await;
        });

        Ok(ret)
    }

    pub async fn send(
        self: &Arc<Self>,
        att: Arc<Attempt>,
        mut wire: Vec<u8>,
    ) -> Result<(), MultiDnsError> {
        let sock = self.ensure_socket().await?;
        let assigned_id = {
            let mut g = self.inner.lock();
            if g.closed {
                return Err(MultiDnsError::Closed);
            }
            if g.pending.len() >= 65535 {
                return Err(MultiDnsError::Io(io::Error::other(
                    "multidns: too many queries in flight",
                )));
            }
            loop {
                g.next_id = g.next_id.wrapping_add(1);
                if !g.pending.contains_key(&g.next_id) {
                    break;
                }
            }
            let id = g.next_id;
            g.pending.insert(id, att);
            id
        };

        set_query_id(&mut wire, assigned_id);
        let send_res = match sock {
            DgramSocket::Udp(u) => u.send(&wire).await.map(|_| ()),
            DgramSocket::Custom(c, dest) => {
                let pkt = PacketBuf::from_slice_with_headroom(0, &wire, 0);
                c.write_packet(pkt, &dest).await
            }
        };

        if let Err(e) = send_res {
            self.inner.lock().pending.remove(&assigned_id);
            return Err(MultiDnsError::Io(e));
        }
        Ok(())
    }

    async fn read_loop(&self, sock: DgramSocket) {
        let mut buf = vec![0u8; 65535];
        loop {
            let recv_res: io::Result<Vec<u8>> = match &sock {
                DgramSocket::Udp(u) => tokio::select! {
                    _ = self.cancel.cancelled() => break,
                    r = u.recv(&mut buf) => r.map(|n| buf[..n].to_vec()),
                },
                DgramSocket::Custom(c, _) => {
                    let mut pbuf = PacketBuf::with_size(65535);
                    tokio::select! {
                        _ = self.cancel.cancelled() => break,
                        r = c.read_packet(&mut pbuf) => r.map(|_| pbuf.bytes().to_vec()),
                    }
                }
            };

            let Ok(pkt) = recv_res else {
                self.inner.lock().sock = None;
                return;
            };
            if pkt.len() < DNS_HEADER_LEN {
                continue;
            }
            let Some(id) = query_id(&pkt) else {
                continue;
            };
            let att_opt = self.inner.lock().pending.remove(&id);
            if let Some(att) = att_opt
                && let Some(relay) = self.relay.upgrade()
            {
                relay.complete_from_dgram(att, Some(pkt), None);
            }
        }
    }

    pub fn scan(&self, now: Instant) -> (Vec<Arc<Attempt>>, Vec<Arc<Attempt>>) {
        let mut expired = Vec::new();
        let mut hedges = Vec::new();
        let mut g = self.inner.lock();
        g.pending.retain(|_, a| {
            let age = now.saturating_duration_since(a.sent);
            if age >= a.timeout {
                expired.push(a.clone());
                false
            } else {
                if !a.probe
                    && a.hedge_after < a.timeout
                    && age >= a.hedge_after
                    && !a.hedged.swap(true, Ordering::AcqRel)
                {
                    hedges.push(a.clone());
                }
                true
            }
        });
        (expired, hedges)
    }

    pub fn close(&self) {
        self.cancel.cancel();
        let mut g = self.inner.lock();
        g.closed = true;
        g.sock = None;
        g.pending.clear();
    }
}
