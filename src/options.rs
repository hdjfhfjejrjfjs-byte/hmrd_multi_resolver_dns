use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sing::Dialer;
use sing::tls::TlsClientConnector;
use url::Url;

use crate::error::MultiDnsError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Udp,
    Tcp,
    Dot,
    Doh,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Dot => "dot",
            Self::Doh => "doh",
        }
    }

    pub fn parse(s: &str) -> Result<Self, MultiDnsError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "tls" | "dot" => Ok(Self::Dot),
            "https" | "doh" => Ok(Self::Doh),
            other => Err(MultiDnsError::Config(format!(
                "unsupported upstream protocol {other:?}"
            ))),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LbStrategy {
    RoundRobin,
    Weighted,
    LowestLatency,
    #[default]
    Auto,
}

impl LbStrategy {
    pub fn from_label(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "roundrobin" | "round_robin" | "round-robin" => Self::RoundRobin,
            "weighted" => Self::Weighted,
            "lowest_latency" | "lowest-latency" => Self::LowestLatency,
            _ => Self::Auto,
        }
    }
}

#[derive(Clone)]
pub struct ResolverConfig {
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub timeout: Duration,
    pub tls_connector: Option<Arc<dyn TlsClientConnector>>,
    pub dialer: Option<Arc<dyn Dialer>>,
    pub weight: i32,
    pub initial_rpm: usize,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            protocol: Protocol::Udp,
            address: String::new(),
            timeout: Duration::ZERO,
            tls_connector: None,
            dialer: None,
            weight: 0,
            initial_rpm: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Options {
    pub default_deadline: Duration,
    pub load_balance: LbStrategy,
    pub probe_interval: Duration,
    pub down_after_failures: usize,
    pub rate_limit_floor_rpm: usize,
    pub rate_limit_uncap_rpm: usize,
    pub rate_limit_additive: usize,
    pub default_resolver_timeout: Duration,
    pub rate_limit_window: Duration,
    pub rate_limit_decrease_factor: f64,
    pub rate_limit_drop_factor: f64,
    pub rate_limit_increase_factor: f64,
    pub rate_limit_recovery_interval: Duration,
    pub rate_limit_uncap_after: Duration,
    pub hedge_delay: Duration,
    pub hedge_min_delay: Duration,
    pub hedge_loss_window: Duration,
    pub max_in_flight: usize,
    pub disable_hedging: bool,
    pub adaptive_timeout_min: Duration,
    pub disable_adaptive_timeout: bool,
    pub max_attempts: usize,
    /// `1` = single primary, `>1` = fanout to N resolvers, `<0` = fanout to all healthy resolvers.
    pub spread_count: isize,
    /// `None` (`fail_fast`) = never hold at rate cap, `Some(Duration::ZERO)` = send immediately to best overflow target,
    /// `Some(d > 0)` = hold up to `d` waiting for capacity before overflowing.
    pub pacing_max_wait: Option<Duration>,
    pub fail_fast: bool,
    pub relay_probe_interval: Duration,
    pub relay_tick: Duration,
}

impl Default for Options {
    fn default() -> Self {
        let mut o = Self {
            default_deadline: Duration::ZERO,
            load_balance: LbStrategy::Auto,
            probe_interval: Duration::ZERO,
            down_after_failures: 0,
            rate_limit_floor_rpm: 0,
            rate_limit_uncap_rpm: 0,
            rate_limit_additive: 0,
            default_resolver_timeout: Duration::ZERO,
            rate_limit_window: Duration::ZERO,
            rate_limit_decrease_factor: 0.0,
            rate_limit_drop_factor: 0.0,
            rate_limit_increase_factor: 0.0,
            rate_limit_recovery_interval: Duration::ZERO,
            rate_limit_uncap_after: Duration::ZERO,
            hedge_delay: Duration::ZERO,
            hedge_min_delay: Duration::ZERO,
            hedge_loss_window: Duration::ZERO,
            max_in_flight: 0,
            disable_hedging: false,
            adaptive_timeout_min: Duration::ZERO,
            disable_adaptive_timeout: false,
            max_attempts: 0,
            spread_count: 1,
            pacing_max_wait: Some(Duration::ZERO),
            fail_fast: false,
            relay_probe_interval: Duration::ZERO,
            relay_tick: Duration::ZERO,
        };
        o.apply_defaults();
        o
    }
}

impl Options {
    pub fn apply_defaults(&mut self) {
        if self.default_deadline.is_zero() {
            self.default_deadline = Duration::from_secs(5);
        }
        if self.probe_interval.is_zero() {
            self.probe_interval = Duration::from_secs(5);
        }
        if self.down_after_failures == 0 {
            self.down_after_failures = 8;
        }
        if self.rate_limit_floor_rpm == 0 {
            self.rate_limit_floor_rpm = 6;
        }
        if self.rate_limit_uncap_rpm == 0 {
            self.rate_limit_uncap_rpm = 60_000;
        }
        if self.rate_limit_additive == 0 {
            self.rate_limit_additive = 5;
        }
        if self.default_resolver_timeout.is_zero() {
            self.default_resolver_timeout = Duration::from_secs(2);
        }
        if self.rate_limit_window.is_zero() {
            self.rate_limit_window = Duration::from_secs(3);
        }
        if self.rate_limit_decrease_factor <= 0.0 {
            self.rate_limit_decrease_factor = 1.2;
        }
        if self.rate_limit_drop_factor <= 0.0 {
            self.rate_limit_drop_factor = 1.15;
        }
        if self.rate_limit_increase_factor <= 0.0 {
            self.rate_limit_increase_factor = 0.1;
        }
        if self.rate_limit_recovery_interval.is_zero() {
            self.rate_limit_recovery_interval = Duration::from_secs(1);
        }
        if self.rate_limit_uncap_after.is_zero() {
            self.rate_limit_uncap_after = Duration::from_secs(15);
        }
        if self.hedge_min_delay.is_zero() {
            self.hedge_min_delay = Duration::from_millis(100);
        }
        if self.hedge_loss_window.is_zero() {
            self.hedge_loss_window = Duration::from_secs(10);
        }
        if self.max_in_flight == 0 {
            self.max_in_flight = 2;
        }
        if self.adaptive_timeout_min.is_zero() {
            self.adaptive_timeout_min = Duration::from_millis(300);
        }
        if self.max_attempts == 0 {
            self.max_attempts = 3;
        }
        if self.relay_probe_interval.is_zero() {
            self.relay_probe_interval = Duration::from_secs(1);
        }
        if self.relay_tick.is_zero() {
            self.relay_tick = Duration::from_millis(10);
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolverInfo {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub weight: i32,
}

#[derive(Debug, Clone)]
pub struct ResolverStat {
    pub id: String,
    pub name: String,
    pub state: String,
    pub valid_count: u64,
    pub invalid_count: u64,
    pub timeout_count: u64,
    pub rate_limited: u64,
    pub current_rpm_cap: usize,
    pub recent_rpm: u64,
    pub in_flight: usize,
    pub sent: u64,
    pub loss_rate: f64,
    pub latency_ewma: Duration,
    pub last_valid: Option<SystemTime>,
    pub last_fail: Option<SystemTime>,
}

fn ensure_port(host: &str, default_port: u16) -> String {
    let h = host.trim();
    if h.is_empty() {
        return String::new();
    }
    if h.starts_with('[') {
        if h.contains("]:") {
            return h.to_string();
        }
        return format!("{h}:{default_port}");
    }
    if let Some((_, port_part)) = h.rsplit_once(':')
        && !h[..h.len() - port_part.len() - 1].contains(':')
        && port_part.parse::<u16>().is_ok()
    {
        return h.to_string();
    }
    if h.contains(':') {
        format!("[{h}]:{default_port}")
    } else {
        format!("{h}:{default_port}")
    }
}

/// Parses `"1.1.1.1"`, `"udp://1.1.1.1:53"`, `"tcp://..."`, `"dot://..."`, `"https://.../dns-query"`, `"doh://..."`.
pub fn parse_resolver_url(s: &str) -> Result<ResolverConfig, MultiDnsError> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(MultiDnsError::Config("empty resolver address".to_string()));
    }
    if !trimmed.contains("://") {
        let address = ensure_port(trimmed, 53);
        return Ok(ResolverConfig {
            protocol: Protocol::Udp,
            address,
            ..ResolverConfig::default()
        });
    }

    let normalized = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("doh://") {
        format!("https://{}", &trimmed[6..])
    } else {
        trimmed.to_string()
    };

    let u = Url::parse(&normalized)
        .map_err(|e| MultiDnsError::Config(format!("parse {trimmed:?}: {e}")))?;
    let scheme = u.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "udp" => {
            let host_port = build_url_host_port(&u, 53)?;
            Ok(ResolverConfig {
                protocol: Protocol::Udp,
                address: host_port,
                ..ResolverConfig::default()
            })
        }
        "tcp" => {
            let host_port = build_url_host_port(&u, 53)?;
            Ok(ResolverConfig {
                protocol: Protocol::Tcp,
                address: host_port,
                ..ResolverConfig::default()
            })
        }
        "dot" | "tls" => {
            let host_port = build_url_host_port(&u, 853)?;
            Ok(ResolverConfig {
                protocol: Protocol::Dot,
                address: host_port,
                ..ResolverConfig::default()
            })
        }
        "https" | "http" => {
            if u.host_str().is_none() {
                return Err(MultiDnsError::Config(format!(
                    "missing host in DoH URL {trimmed:?}"
                )));
            }
            Ok(ResolverConfig {
                protocol: Protocol::Doh,
                address: u.to_string(),
                ..ResolverConfig::default()
            })
        }
        other => Err(MultiDnsError::Config(format!(
            "unsupported scheme {other:?} in {trimmed:?}"
        ))),
    }
}

fn build_url_host_port(u: &Url, default_port: u16) -> Result<String, MultiDnsError> {
    let host = u
        .host_str()
        .ok_or_else(|| MultiDnsError::Config(format!("missing host in {u}")))?;
    let port = u.port().unwrap_or(default_port);
    Ok(format!("{host}:{port}"))
}

pub fn validate_resolver(address: &str) -> Result<(), MultiDnsError> {
    let cfg = parse_resolver_url(address)?;
    if cfg.protocol == Protocol::Doh {
        return Ok(());
    }
    let socks = sing::Socksaddr::parse(&cfg.address);
    let host = socks.host_str();
    if host.is_empty() || host.contains('/') || host.contains(' ') || socks.port == 0 {
        return Err(MultiDnsError::Config(format!(
            "invalid resolver host/port in {address:?}"
        )));
    }
    Ok(())
}
