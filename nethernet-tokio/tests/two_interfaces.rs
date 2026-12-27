//! A client that checks a server from two addresses and sends its data from the second.
use bytes::Bytes;
use futures::StreamExt;
use nethernet::connection::{Connection, ConnectionInput, IceMode};
use nethernet::prelude::{HttpSignalerConfig, ServerIdentity};
use nethernet::sans::Sans;
use nethernet::session::{Channel, Session, SessionEvent, SessionOutput};
use nethernet::util::stun;
use nethernet_tokio::signaling::http::{HttpServerConfig, HttpSignaling, HttpSignalingServer};
use nethernet_tokio::{ConnectionConfig, NetherServer, Signal};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::net::UdpSocket;

const NETWORK_ID: &str = "1234";
const USE_CANDIDATE: [u8; 4] = [0x00, 0x25, 0x00, 0x00];

struct Client {
    connection: Connection,
    first: UdpSocket,
    second: UdpSocket,
}

impl Client {
    /// Negotiates with the server at `url`; nothing has been sent over UDP yet.
    async fn negotiate(id: u64, url: String, [first, second]: [UdpSocket; 2]) -> Self {
        let now = Instant::now();
        let (session, description) = Session::new(first.local_addr().unwrap(), true, now).unwrap();
        let (mut connection, offer) =
            Connection::connect(session, description, id, url.clone(), IceMode::Full);

        let signaling = HttpSignaling::new(NETWORK_ID.to_string()).unwrap();
        let mut signals = signaling.signals();
        signaling
            .signal(Signal::offer(id, offer[0].data.clone(), url))
            .await
            .unwrap();
        let answer = signals.next().await.unwrap();
        connection
            .handle(ConnectionInput::Signal(answer, now))
            .unwrap();

        Self {
            connection,
            first,
            second,
        }
    }

    /// Only the first address is nominated, everything that is not STUN leaves from the second.
    async fn flush(&mut self) -> bool {
        let mut ready = false;
        while let Some(output) = self.connection.poll() {
            match output {
                SessionOutput::Send(data, to) => {
                    let is_stun = stun::is_stun(&data);
                    if is_stun {
                        self.first.send_to(&data, to).await.unwrap();
                    }
                    if !data.windows(4).any(|w| is_stun && w == USE_CANDIDATE) {
                        self.second.send_to(&data, to).await.unwrap();
                    }
                }
                SessionOutput::Event(SessionEvent::Ready) => ready = true,
                SessionOutput::Event(SessionEvent::Failed) => panic!("the connection failed"),
                SessionOutput::Message(..) | SessionOutput::Wait(_) => {}
            }
        }
        ready
    }

    async fn run_until_ready(&mut self) {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let (mut a, mut b) = (vec![0; 2048], vec![0; 2048]);
        while !self.flush().await {
            let input = tokio::select! {
                Ok((n, from)) = self.first.recv_from(&mut a) => {
                    ConnectionInput::Packet(a[..n].into(), from, Instant::now())
                }
                Ok((n, from)) = self.second.recv_from(&mut b) => {
                    ConnectionInput::Packet(b[..n].into(), from, Instant::now())
                }
                _ = tick.tick() => ConnectionInput::Timeout(Instant::now()),
            };
            let _ = self.connection.handle(input);
        }
    }
}

async fn serve() -> (String, NetherServer) {
    let config = HttpServerConfig {
        network_id: NETWORK_ID.to_string(),
        signaler: HttpSignalerConfig {
            token_trust: None,
            ..Default::default()
        },
        ..Default::default()
    };
    let signaling = HttpSignalingServer::bind("127.0.0.1:0".parse().unwrap(), config)
        .await
        .unwrap();
    let url = format!("http://{}", signaling.local_addr());
    let identity = ServerIdentity::generate("server", SystemTime::now()).unwrap();
    let listener = NetherServer::bind_with(
        signaling,
        ConnectionConfig {
            media_addr: Some("127.0.0.1:0".parse().unwrap()),
            identity: Some(Arc::new(identity)),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (url, listener)
}

async fn interfaces() -> [UdpSocket; 2] {
    [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_sends_from_another_interface_than_the_selected_one_joins() {
    let (url, mut listener) = serve().await;
    let mut client = Client::negotiate(42, url, interfaces().await).await;
    tokio::time::timeout(Duration::from_secs(5), client.run_until_ready())
        .await
        .expect("the join should complete");

    let mut accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("the server should have the session")
        .unwrap();
    let addr = accepted.session.remote_addr().await.socket_addr;
    assert_eq!(addr, Some(client.first.local_addr().unwrap()));

    let message = Bytes::from_static(b"from the second address");
    let send = ConnectionInput::Send(Channel::Reliable, message.clone(), Instant::now());
    client.connection.handle(send).unwrap();
    client.flush().await;
    let received = tokio::time::timeout(Duration::from_secs(5), accepted.reliable.recv())
        .await
        .expect("the message should arrive")
        .unwrap();
    assert_eq!(received, Some(message));
}

/// Its former session still waits for it, as after a crash or a lost goodbye.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_starts_over_on_its_sockets_joins_at_once() {
    let (url, mut listener) = serve().await;
    let mut sockets = interfaces().await;
    let mut accepted = Vec::new();
    for id in [1, 2] {
        let mut client = Client::negotiate(id, url.clone(), sockets).await;
        tokio::time::timeout(Duration::from_secs(4), client.run_until_ready())
            .await
            .expect("the join should complete");
        let session = tokio::time::timeout(Duration::from_secs(4), listener.accept())
            .await
            .expect("the server should have the session")
            .unwrap();
        accepted.push(session);
        sockets = [client.first, client.second];
    }
    assert!(!accepted[0].session.is_closed().await);
}
