//! A connected session driven by one task, with reliable and unreliable channels and peer metadata.
pub(crate) mod command;
#[cfg(test)]
mod tests;

pub(crate) use command::Command;

use crate::addr::Addr;
use crate::error::{NetherError, Result};
use crate::transport::shared::SharedRoute;
use bytes::Bytes;
use nethernet::connection::{Connection as SansConnection, ConnectionInput};
use nethernet::identity::PlayerInfo;
use nethernet::sans::Sans;
pub use nethernet::session::Channel;
use nethernet::session::{SessionEvent, SessionOutput};
use nethernet::util::stun;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

const MAX_IDLE: Duration = Duration::from_secs(1);

const PACKET_CHANNEL_CAPACITY: usize = 1024;

/// How long a closing session waits for the peer to acknowledge what was sent; long enough for
/// a lost packet to be sent again three times.
const LINGER: Duration = Duration::from_secs(10);

struct CloseGuard(CancellationToken);

impl Drop for CloseGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// The UDP socket a session exchanges datagrams over.
pub(crate) enum SessionSocket {
    Owned(Arc<UdpSocket>),
    Shared(SharedRoute),
}

impl SessionSocket {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(Box<[u8]>, SocketAddr)> {
        match self {
            Self::Owned(socket) => {
                let (n, from) = socket.recv_from(buf).await?;
                Ok((buf[..n].into(), from))
            }
            Self::Shared(route) => match route.recv_from().await {
                Some(datagram) => Ok(datagram),
                None => std::future::pending().await,
            },
        }
    }

    async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Owned(socket) => socket.send_to(data, to).await,
            Self::Shared(route) => route.send_to(data, to).await,
        }
    }

    fn claim(&mut self, addr: SocketAddr) {
        if let Self::Shared(route) = self {
            route.claim(addr);
        }
    }

    fn add_checked(&mut self, addr: SocketAddr) {
        if let Self::Shared(route) = self {
            route.add_checked(addr);
        }
    }
}

/// Cloneable handle; the connection closes once every handle and receiver is dropped, as if by
/// [`Session::close`].
#[derive(Clone)]
pub struct Session {
    local_addr: Addr,
    remote_addr: Addr,
    command_tx: mpsc::UnboundedSender<Command>,
    close_token: CancellationToken,
    finished: CancellationToken,
    _guard: Arc<CloseGuard>,
}

/// Incoming messages of one channel; yields None once the connection closes.
pub struct SessionReceiver {
    rx: mpsc::Receiver<Bytes>,
    _guard: Arc<CloseGuard>,
}

impl SessionReceiver {
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        Ok(self.rx.recv().await)
    }

    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        self.rx.poll_recv(cx)
    }
}

/// A connected session with its reliable and unreliable receivers.
pub struct AcceptedSession {
    pub session: Session,
    pub reliable: SessionReceiver,
    pub unreliable: SessionReceiver,
}

impl Session {
    pub(crate) fn spawn(
        socket: SessionSocket,
        connection: SansConnection,
        local: Addr,
        remote: Addr,
    ) -> (
        Self,
        SessionReceiver,
        SessionReceiver,
        oneshot::Receiver<()>,
    ) {
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (packet_tx, packet_rx) = mpsc::channel(PACKET_CHANNEL_CAPACITY);
        let (unreliable_tx, unreliable_rx) = mpsc::channel(PACKET_CHANNEL_CAPACITY);
        let (ready_tx, ready_rx) = oneshot::channel();
        let close_token = CancellationToken::new();
        let finished = CancellationToken::new();

        let driver = Driver {
            socket,
            connection,
            reliable: Some(packet_tx),
            unreliable: Some(unreliable_tx),
            ready: Some(ready_tx),
            close_token: close_token.clone(),
            wake: Instant::now() + MAX_IDLE,
            failed: false,
            remote_addr: None,
            rtt: None,
            player: None,
            host: None,
        };
        let on_end = finished.clone().drop_guard();
        tokio::spawn(async move {
            let _on_end = on_end;
            driver.run(command_rx).await;
        });

        let guard = Arc::new(CloseGuard(close_token.clone()));

        let session = Self {
            local_addr: local,
            remote_addr: remote,
            command_tx,
            close_token,
            finished,
            _guard: guard.clone(),
        };

        (
            session,
            SessionReceiver {
                rx: packet_rx,
                _guard: guard.clone(),
            },
            SessionReceiver {
                rx: unreliable_rx,
                _guard: guard,
            },
            ready_rx,
        )
    }

    pub(crate) fn signal_sender(&self) -> mpsc::UnboundedSender<Command> {
        self.command_tx.clone()
    }

    pub(crate) fn close_token(&self) -> CancellationToken {
        self.close_token.clone()
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        self.send_on(Channel::Reliable, data).await
    }

    /// The message must fit one segment (guide section 6.1).
    pub async fn send_unreliable(&self, data: Bytes) -> Result<()> {
        self.send_on(Channel::Unreliable, data).await
    }

    async fn send_on(&self, channel: Channel, data: Bytes) -> Result<()> {
        if self.close_token.is_cancelled() {
            return Err(NetherError::ConnectionClosed);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.command_tx
            .send(Command::Send(channel, data, reply_tx))
            .map_err(|_| NetherError::ConnectionClosed)?;
        reply_rx.await.map_err(|_| NetherError::ConnectionClosed)?
    }

    /// Starts closing and returns without waiting for teardown.
    ///
    /// Nothing more is received or accepted for sending. What was accepted before is still
    /// delivered in the background, for at most 10 seconds and only while the runtime runs; then
    /// the peer is told that the session ended. The UDP port of the session, or of its server, may
    /// be in use until then. A program that exits or binds that port again should wait for
    /// [`Session::finished`] first.
    pub async fn close(&self) -> Result<()> {
        self.close_token.cancel();
        Ok(())
    }

    pub async fn local_addr(&self) -> Addr {
        self.local_addr.clone()
    }

    pub async fn remote_addr(&self) -> Addr {
        let (reply_tx, reply_rx) = oneshot::channel();
        let socket_addr = match self.command_tx.send(Command::RemoteAddr(reply_tx)) {
            Ok(()) => reply_rx.await.ok().flatten(),
            Err(_) => None,
        };
        Addr {
            socket_addr,
            ..self.remote_addr.clone()
        }
    }

    /// None until a round trip time has been measured.
    pub async fn rtt(&self) -> Option<Duration> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.command_tx.send(Command::Rtt(reply_tx)).is_err() {
            return None;
        }
        reply_rx.await.ok().flatten()
    }

    /// Records the validated identity of the peer; the HTTP server sets it after admission.
    pub async fn set_player(&self, player: Arc<PlayerInfo>) {
        let _ = self.command_tx.send(Command::SetPlayer(player));
    }

    pub async fn player(&self) -> Option<Arc<PlayerInfo>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.command_tx.send(Command::Player(reply_tx)).is_err() {
            return None;
        }
        reply_rx.await.ok().flatten()
    }

    /// Records the Host header of the offer request, HTTP signaling only.
    pub async fn set_host(&self, host: String) {
        let _ = self.command_tx.send(Command::SetHost(host));
    }

    pub async fn host(&self) -> Option<String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.command_tx.send(Command::Host(reply_tx)).is_err() {
            return None;
        }
        reply_rx.await.ok().flatten()
    }

    pub async fn closed(&self) {
        self.close_token.cancelled().await
    }

    pub async fn is_closed(&self) -> bool {
        self.close_token.is_cancelled()
    }

    /// Resolves once a closed session has delivered what it could and told the peer, at most about
    /// 10 seconds after the close.
    pub async fn finished(&self) {
        self.finished.cancelled().await
    }
}

/// The agent accepts these only with the credentials of its session, unlike indications.
fn is_binding_request(datagram: &[u8]) -> bool {
    stun::is_stun(datagram) && datagram.starts_with(&[0x00, 0x01])
}

/// The task that owns the connection of one session.
struct Driver {
    socket: SessionSocket,
    connection: SansConnection,
    reliable: Option<mpsc::Sender<Bytes>>,
    unreliable: Option<mpsc::Sender<Bytes>>,
    ready: Option<oneshot::Sender<()>>,
    close_token: CancellationToken,
    wake: Instant,
    failed: bool,
    remote_addr: Option<SocketAddr>,
    rtt: Option<Duration>,
    player: Option<Arc<PlayerInfo>>,
    host: Option<String>,
}

impl Driver {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        let mut buf = vec![0u8; 65536];
        let close_token = self.close_token.clone();

        while !self.failed {
            tokio::select! {
                biased;

                _ = close_token.cancelled() => break,
                received = self.socket.recv_from(&mut buf) => self.handle_received(received),
                command = commands.recv() => match command {
                    Some(command) => self.handle_command(command),
                    None => break,
                },
                _ = tokio::time::sleep_until(self.wake.into()) => self.handle_timeout(),
            }
            self.flush().await;
        }

        close_token.cancel();
        self.reliable = None;
        self.unreliable = None;
        commands.close();
        if !self.failed {
            while let Ok(command) = commands.try_recv() {
                self.handle_command(command);
            }
            if tokio::time::timeout(LINGER, self.drain(&mut buf))
                .await
                .is_err()
            {
                tracing::debug!("closing with messages the peer has not acknowledged");
            }
        }
        drop(commands);

        self.connection.close(Instant::now());
        self.flush().await;
    }

    /// Keeps the connection going until the peer has acknowledged everything sent.
    async fn drain(&mut self, buf: &mut [u8]) {
        self.flush().await;
        while !self.failed && self.connection.buffered_amount() > 0 {
            tokio::select! {
                biased;

                received = self.socket.recv_from(buf) => self.handle_received(received),
                _ = tokio::time::sleep_until(self.wake.into()) => self.handle_timeout(),
            }
            self.flush().await;
        }
    }

    fn handle_received(&mut self, received: io::Result<(Box<[u8]>, SocketAddr)>) {
        match received {
            Ok((data, from)) => {
                let is_check = is_binding_request(&data);
                let input = ConnectionInput::Packet(data, from, Instant::now());
                match self.connection.handle(input) {
                    Ok(()) if is_check => self.socket.add_checked(from),
                    Ok(()) => {}
                    Err(e) => tracing::debug!("packet handling error: {e}"),
                }
            }
            Err(e) => tracing::debug!("recv error: {e}"),
        }
    }

    fn handle_timeout(&mut self) {
        let input = ConnectionInput::Timeout(Instant::now());
        if let Err(e) = self.connection.handle(input) {
            tracing::debug!("timeout handling error: {e}");
        }
    }

    fn handle_command(&mut self, command: Command) {
        match command {
            Command::Send(channel, data, reply) => {
                let result = self
                    .connection
                    .handle(ConnectionInput::Send(channel, data, Instant::now()))
                    .map_err(NetherError::from);
                let _ = reply.send(result);
            }
            Command::Signal(signal) => {
                let input = ConnectionInput::Signal(signal, Instant::now());
                if let Err(e) = self.connection.handle(input) {
                    tracing::debug!("signal handling error: {e}");
                }
            }
            Command::RemoteAddr(reply) => {
                let _ = reply.send(self.remote_addr);
            }
            Command::Rtt(reply) => {
                let _ = reply.send(self.rtt);
            }
            Command::SetPlayer(player) => self.player = Some(player),
            Command::Player(reply) => {
                let _ = reply.send(self.player.clone());
            }
            Command::SetHost(host) => self.host = Some(host),
            Command::Host(reply) => {
                let _ = reply.send(self.host.clone());
            }
        }
    }

    /// Carries out what the connection asks for and refreshes what is known about the peer.
    async fn flush(&mut self) {
        while let Some(output) = self.connection.poll() {
            match output {
                SessionOutput::Send(data, to) => {
                    if let Err(e) = self.socket.send_to(&data, to).await {
                        tracing::debug!("send_to error: {e}");
                    }
                }
                SessionOutput::Event(SessionEvent::Ready) => {
                    self.remote_addr = self.connection.remote_addr();
                    if let Some(tx) = self.ready.take() {
                        let _ = tx.send(());
                    }
                }
                SessionOutput::Event(SessionEvent::Failed) => {
                    tracing::debug!("session transport failed, closing");
                    self.failed = true;
                    return;
                }
                SessionOutput::Message(Channel::Reliable, data) => {
                    if !self.deliver(Bytes::from(data)).await {
                        break;
                    }
                }
                SessionOutput::Message(Channel::Unreliable, data) => {
                    if let Some(tx) = &self.unreliable {
                        let _ = tx.try_send(Bytes::from(data));
                    }
                }
                SessionOutput::Wait(wait) => {
                    self.wake = Instant::now() + wait.min(MAX_IDLE);
                }
            }
        }

        if let Some(addr) = self.connection.remote_addr() {
            self.socket.claim(addr);
        }
        self.rtt = self.connection.rtt();
    }

    /// Whether flushing can go on. A full channel holds the session up until it is read or closed.
    async fn deliver(&mut self, data: Bytes) -> bool {
        let Some(tx) = &self.reliable else {
            return true;
        };
        tokio::select! {
            biased;

            _ = tx.send(data) => true,
            _ = self.close_token.cancelled() => false,
        }
    }
}
