use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use rand::Rng;
use rand::seq::SliceRandom;
use sing::CancelToken;
use tokio::sync::mpsc;

use crate::dns_wire::{inspect_dns_wire, wire_rcode};
use crate::error::MultiDnsError;
use crate::health::{FailKind, HealthState, ResolverState, best_latency, classify};
use crate::options::{LbStrategy, Options};

pub struct Pool {
    resolvers: RwLock<Vec<Arc<ResolverState>>>,
    rr_index: AtomicUsize,
    opts: Arc<Options>,
}

impl Pool {
    pub fn new(opts: Arc<Options>) -> Arc<Self> {
        Arc::new(Self {
            resolvers: RwLock::new(Vec::new()),
            rr_index: AtomicUsize::new(0),
            opts,
        })
    }

    pub fn add(&self, rs: Arc<ResolverState>) {
        self.resolvers.write().push(rs);
    }

    pub fn remove(&self, id: &str) -> Option<Arc<ResolverState>> {
        let mut g = self.resolvers.write();
        let pos = g.iter().position(|r| r.id == id)?;
        Some(g.remove(pos))
    }

    pub fn snapshot(&self) -> Vec<Arc<ResolverState>> {
        self.resolvers.read().clone()
    }

    pub fn candidates(&self) -> Vec<Arc<ResolverState>> {
        let all = self.snapshot();
        if all.is_empty() {
            return Vec::new();
        }
        let mut healthy = Vec::new();
        let mut limited = Vec::new();
        for r in all {
            match r.current_state() {
                HealthState::Healthy => healthy.push(r),
                HealthState::RateLimited => limited.push(r),
                HealthState::Down => {}
            }
        }

        match self.opts.load_balance {
            LbStrategy::Auto => {
                sort_by_cost(&mut healthy);
                sort_by_cost(&mut limited);
            }
            LbStrategy::LowestLatency => {
                sort_by_latency(&mut healthy);
                sort_by_latency(&mut limited);
            }
            LbStrategy::Weighted => {
                shuffle_weighted(&mut healthy);
                shuffle_weighted(&mut limited);
            }
            LbStrategy::RoundRobin => {
                let shift = self.rr_index.fetch_add(1, Ordering::Relaxed) + 1;
                rotate_slice(&mut healthy, shift);
            }
        }

        healthy.extend(limited);
        healthy
    }

    pub async fn resolve(
        &self,
        cancel: &CancelToken,
        query: &[u8],
        deadline: Duration,
    ) -> Result<Vec<u8>, MultiDnsError> {
        inspect_dns_wire(query)?;
        let mut candidates = self.candidates();
        if candidates.is_empty() {
            let all = self.snapshot();
            if all.is_empty() {
                return Err(MultiDnsError::NoResolvers);
            }
            candidates = all;
        }

        let max_in_flight = if self.opts.disable_hedging {
            1
        } else {
            self.opts.max_in_flight.max(1)
        };
        let hedge_cancel = cancel.child();
        let (tx, mut rx) = mpsc::channel::<Result<Vec<u8>, MultiDnsError>>(candidates.len() + 1);

        let deadline_at = tokio::time::Instant::now()
            + if deadline.is_zero() {
                self.opts.default_deadline
            } else {
                deadline
            };

        let mut next_idx = 0usize;
        let mut in_flight = 0usize;
        let mut ever_sent = false;
        let mut last_err = String::from("throttled");
        let mut last_launched: Option<Arc<ResolverState>> = None;

        let launch_next = |next_idx: &mut usize,
                           in_flight: &mut usize,
                           ever_sent: &mut bool,
                           last_launched: &mut Option<Arc<ResolverState>>|
         -> bool {
            let now = Instant::now();
            while *next_idx < candidates.len() {
                let c = candidates[*next_idx].clone();
                *next_idx += 1;
                if !c.bucket.try_acquire(now) {
                    continue;
                }
                *ever_sent = true;
                *in_flight += 1;
                *last_launched = Some(c.clone());
                let tx_cl = tx.clone();
                let q_vec = query.to_vec();
                let hc = hedge_cancel.clone();
                tokio::spawn(async move {
                    let res = attempt_once(&hc, &c, &q_vec).await;
                    let _ = tx_cl.send(res).await;
                });
                return true;
            }
            false
        };

        launch_next(
            &mut next_idx,
            &mut in_flight,
            &mut ever_sent,
            &mut last_launched,
        );

        while in_flight > 0 {
            let hedge_dur = if in_flight < max_in_flight && next_idx < candidates.len() {
                last_launched.as_ref().map(|r| r.hedge_delay())
            } else {
                None
            };

            tokio::select! {
                _ = cancel.cancelled() => {
                    hedge_cancel.cancel();
                    return Err(MultiDnsError::Canceled);
                }
                _ = tokio::time::sleep_until(deadline_at) => {
                    hedge_cancel.cancel();
                    return Err(MultiDnsError::AllResolversFailed("deadline exceeded".to_string()));
                }
                _ = async {
                    match hedge_dur {
                        Some(d) => tokio::time::sleep(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    launch_next(
                        &mut next_idx,
                        &mut in_flight,
                        &mut ever_sent,
                        &mut last_launched,
                    );
                }
                maybe_res = rx.recv() => {
                    let Some(res) = maybe_res else { break };
                    in_flight -= 1;
                    match res {
                        Ok(mut resp) => {
                            hedge_cancel.cancel();
                            if resp.len() >= 2 && query.len() >= 2 {
                                resp[0] = query[0];
                                resp[1] = query[1];
                            }
                            return Ok(resp);
                        }
                        Err(e) => {
                            if !e.is_canceled() {
                                last_err = e.to_string();
                            }
                            launch_next(
                                &mut next_idx,
                                &mut in_flight,
                                &mut ever_sent,
                                &mut last_launched,
                            );
                        }
                    }
                }
            }
        }

        if !ever_sent
            && !candidates.is_empty()
            && !cancel.is_cancelled()
            && tokio::time::Instant::now() < deadline_at
        {
            let rem = deadline_at.saturating_duration_since(tokio::time::Instant::now());
            if let Ok(res) = tokio::time::timeout(rem, attempt_once(cancel, &candidates[0], query)).await
            {
                match res {
                    Ok(mut resp) => {
                        if resp.len() >= 2 && query.len() >= 2 {
                            resp[0] = query[0];
                            resp[1] = query[1];
                        }
                        return Ok(resp);
                    }
                    Err(e) => last_err = e.to_string(),
                }
            } else {
                last_err = "deadline exceeded".to_string();
            }
        }

        hedge_cancel.cancel();
        Err(MultiDnsError::AllResolversFailed(last_err))
    }
}

async fn attempt_once(
    cancel: &CancelToken,
    rs: &Arc<ResolverState>,
    query: &[u8],
) -> Result<Vec<u8>, MultiDnsError> {
    let per_attempt = rs.attempt_timeout();
    let start = Instant::now();
    rs.inflight.fetch_add(1, Ordering::Relaxed);
    rs.sent.fetch_add(1, Ordering::Relaxed);
    let res = rs.up.exchange(cancel, query, per_attempt).await;
    rs.inflight.fetch_sub(1, Ordering::Relaxed);
    let latency = start.elapsed();

    if cancel.is_cancelled() {
        return Err(MultiDnsError::Canceled);
    }

    match res {
        Ok(resp) => {
            let kind = classify(Some(&resp), None);
            rs.record(Instant::now(), kind, latency, Some(query));
            if kind == FailKind::None {
                Ok(resp)
            } else {
                Err(MultiDnsError::UpstreamRcode(wire_rcode(&resp).unwrap_or(2)))
            }
        }
        Err(err) => {
            let kind = classify(None, Some(&err));
            rs.record(Instant::now(), kind, latency, Some(query));
            Err(err)
        }
    }
}

pub fn sort_by_cost(rs: &mut [Arc<ResolverState>]) {
    rs.shuffle(&mut rand::thread_rng());
    let unmeasured = best_latency(rs);
    rs.sort_by(|a, b| a.cost(unmeasured).total_cmp(&b.cost(unmeasured)));
}

pub fn sort_by_latency(rs: &mut [Arc<ResolverState>]) {
    rs.sort_by(|a, b| {
        let la = a.latency_ewma();
        let lb = b.latency_ewma();
        match (la.is_zero(), lb.is_zero()) {
            (true, true) => std::cmp::Ordering::Equal,
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            (false, false) => la.cmp(&lb),
        }
    });
}

pub fn shuffle_weighted(rs: &mut [Arc<ResolverState>]) {
    let mut rng = rand::thread_rng();
    for i in 0..rs.len() {
        let total: i64 = rs[i..]
            .iter()
            .map(|r| i64::from(r.cfg.weight.max(0)))
            .sum();
        if total <= 0 {
            return;
        }
        let mut pick = rng.gen_range(0..total);
        for j in i..rs.len() {
            let w = i64::from(rs[j].cfg.weight.max(0));
            if pick < w {
                rs.swap(i, j);
                break;
            }
            pick -= w;
        }
    }
}

pub fn rotate_slice<T>(rs: &mut [T], by: usize) {
    if rs.len() > 1 {
        let shift = by % rs.len();
        rs.rotate_left(shift);
    }
}
