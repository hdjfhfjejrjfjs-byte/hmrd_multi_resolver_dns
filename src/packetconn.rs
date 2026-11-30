use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use sing::{AsyncPacketConn, PacketBuf, Socksaddr};
use tokio::sync::{Notify, mpsc};

use crate::dns_wire::inspect_dns_wire;
use crate::relay::Relay;

/// In-process `AsyncPacketConn` speaking raw DNS wire packets directly into the `Manager`'s `Relay`.
pub struct PoolPacketConn {
    relay: Arc<Relay>,
    recv_tx: mpsc::Sender<Vec<u8>>,
    recv_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: AtomicBool,
    close_notify: Notify,
}

impl PoolPacketConn {
    pub(crate) fn new(relay: Arc<Relay>) -> Arc<Self> {
        let (recv_tx, recv_rx) = mpsc::channel(4096);
        Arc::new(Self {
            relay,
            recv_tx,
            recv_rx: tokio::sync::Mutex::new(recv_rx),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        })
    }

    pub async fn send_dns(&self, wire: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multidns packet conn closed",
            ));
        }
        inspect_dns_wire(wire)?;
        let tx = self.recv_tx.clone();
        self.relay
            .submit(
                wire,
                Box::new(move |resp| {
                    let _ = tx.try_send(resp);
                }),
            )
            .await?;
        Ok(())
    }

    pub async fn recv_dns(&self) -> io::Result<Vec<u8>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "multidns packet conn closed",
            ));
        }
        let mut rx = self.recv_rx.lock().await;
        tokio::select! {
            _ = self.close_notify.notified() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "multidns packet conn closed")),
            item = rx.recv() => item.ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "multidns packet conn closed")),
        }
    }

    pub fn close_sync(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
        }
    }
}

#[async_trait]
impl AsyncPacketConn for PoolPacketConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let pkt = self.recv_dns().await?;
        let free = buf.free_bytes_mut();
        let n = free.len().min(pkt.len());
        free[..n].copy_from_slice(&pkt[..n]);
        buf.advance_end(n);
        Ok(Socksaddr::parse("127.0.0.1:53"))
    }

    async fn write_packet(&self, packet: PacketBuf, _destination: &Socksaddr) -> io::Result<()> {
        self.send_dns(packet.bytes()).await
    }

    async fn close(&self) -> io::Result<()> {
        self.close_sync();
        Ok(())
    }
}
