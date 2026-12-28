//! Two sessions on real sockets whose datagrams pass a relay that can delay or swallow them.
use super::*;
use futures::future::join_all;
use nethernet::connection::IceMode;
use nethernet::session::Session as SansSession;
use std::future::poll_fn;
use std::net::Ipv4Addr;
use std::pin::pin;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::time::timeout;

const LATENCY: Duration = Duration::from_millis(20);

struct Relay {
    cut: Arc<AtomicBool>,
}

impl Relay {
    /// Forwards what `from` receives out of `to`, to the socket at `target`.
    fn forward(&self, from: Arc<UdpSocket>, to: Arc<UdpSocket>, target: SocketAddr) {
        let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
        let cut = self.cut.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok((n, _)) = from.recv_from(&mut buf).await {
                if !cut.load(Ordering::Relaxed) {
                    let _ = tx.send((Instant::now() + LATENCY, buf[..n].to_vec()));
                }
            }
        });
        tokio::spawn(async move {
            while let Some((due, datagram)) = rx.recv().await {
                tokio::time::sleep_until(due.into()).await;
                let _ = to.send_to(&datagram, target).await;
            }
        });
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::Relaxed);
    }
}

struct End {
    session: Session,
    reliable: SessionReceiver,
    unreliable: SessionReceiver,
    /// Upgrades for as long as the task of the session runs.
    socket: Weak<UdpSocket>,
}

impl End {
    async fn task_ended(&self) {
        while self.socket.upgrade().is_some() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn receive_all(&mut self) -> Vec<Bytes> {
        let mut received = Vec::new();
        while let Some(message) = self.reliable.recv().await.unwrap() {
            received.push(message);
        }
        received
    }
}

async fn socket() -> (Arc<UdpSocket>, SocketAddr) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    (Arc::new(socket), addr)
}

async fn connected() -> (End, End, Relay) {
    connected_on(&tokio::runtime::Handle::current()).await
}

/// Runs the first session on `runtime`.
async fn connected_on(runtime: &tokio::runtime::Handle) -> (End, End, Relay) {
    let (offerer_socket, offerer_addr) = socket().await;
    let (answerer_socket, answerer_addr) = socket().await;
    let (offerer_seen, offerer_public) = socket().await;
    let (answerer_seen, answerer_public) = socket().await;
    let relay = Relay {
        cut: Arc::default(),
    };
    relay.forward(answerer_seen.clone(), offerer_seen.clone(), answerer_addr);
    relay.forward(offerer_seen, answerer_seen, offerer_addr);

    let now = Instant::now();
    let (session, description) = SansSession::new(offerer_public, true, now).unwrap();
    let (mut offerer, offer) =
        SansConnection::connect(session, description, 1, "peer".to_string(), IceMode::Full);
    let (remote, candidates) = SansConnection::parse_offer(&offer[0]).unwrap();
    let (session, description) = SansSession::new(answerer_public, false, now).unwrap();
    let (answerer, answer) = SansConnection::accept(
        session,
        description,
        &offer[0],
        remote,
        candidates,
        IceMode::Full,
        now,
    )
    .unwrap();
    for signal in answer {
        offerer
            .handle(ConnectionInput::Signal(signal, now))
            .unwrap();
    }

    let mut ends = Vec::new();
    let current = tokio::runtime::Handle::current();
    for (socket, connection, runtime) in [
        (offerer_socket, offerer, runtime),
        (answerer_socket, answerer, &current),
    ] {
        let _on = runtime.enter();
        let weak = Arc::downgrade(&socket);
        let (session, reliable, unreliable, ready) = Session::spawn(
            SessionSocket::Owned(socket),
            connection,
            Addr::default(),
            Addr::default(),
        );
        let end = End {
            session,
            reliable,
            unreliable,
            socket: weak,
        };
        ends.push((end, ready));
    }
    let (answerer, answerer_ready) = ends.pop().unwrap();
    let (offerer, offerer_ready) = ends.pop().unwrap();
    for ready in [offerer_ready, answerer_ready] {
        timeout(Duration::from_secs(10), ready)
            .await
            .unwrap()
            .unwrap();
    }
    (offerer, answerer, relay)
}

fn messages(count: usize, len: usize) -> Vec<Bytes> {
    (0..count)
        .map(|i| Bytes::from([&(i as u32).to_be_bytes()[..], &vec![7; len]].concat()))
        .collect()
}

async fn send_all(session: &Session, messages: &[Bytes]) {
    for message in messages {
        session.send(message.clone()).await.unwrap();
    }
}

#[tokio::test]
async fn messages_accepted_before_a_close_are_delivered() {
    let (sender, mut receiver, _relay) = connected().await;
    let sent = messages(200, 5_000);
    send_all(&sender.session, &sent).await;

    sender.session.close().await.unwrap();
    assert!(sender.session.is_closed().await);

    let received = timeout(Duration::from_secs(8), receiver.receive_all())
        .await
        .expect("the receiver should learn of the close");
    assert_eq!(received.len(), sent.len());
    assert!(received == sent, "messages out of order or damaged");
    timeout(Duration::from_secs(1), sender.task_ended())
        .await
        .expect("nothing is left to do");
}

#[tokio::test]
async fn messages_accepted_before_the_last_handle_is_dropped_are_delivered() {
    let (sender, mut receiver, _relay) = connected().await;
    let sent = messages(200, 5_000);
    send_all(&sender.session, &sent).await;

    drop(sender);

    let received = timeout(Duration::from_secs(8), receiver.receive_all())
        .await
        .expect("the receiver should learn of the close");
    assert!(received == sent, "{} of {}", received.len(), sent.len());
}

#[tokio::test]
async fn sends_queued_when_a_close_is_called_are_handled_in_order() {
    let (sender, mut receiver, _relay) = connected().await;
    let (first, second) = (Bytes::from("first"), Bytes::from("second"));
    let mut one = pin!(sender.session.send(first.clone()));
    let mut two = pin!(sender.session.send(second.clone()));
    poll_fn(|cx| {
        assert!(one.as_mut().poll(cx).is_pending());
        assert!(two.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    sender.session.close().await.unwrap();

    assert!(matches!(
        sender.session.send(Bytes::from("late")).await,
        Err(NetherError::ConnectionClosed)
    ));
    one.await.unwrap();
    two.await.unwrap();
    let received = timeout(Duration::from_secs(2), receiver.receive_all())
        .await
        .expect("the receiver should learn of the close");
    assert_eq!(received, [first, second]);
}

#[tokio::test]
async fn the_peer_of_a_closed_session_is_told_at_once() {
    let (closing, mut peer, _relay) = connected().await;

    closing.session.close().await.unwrap();

    timeout(Duration::from_secs(1), peer.session.closed())
        .await
        .expect("the peer should not have to time out");
    assert_eq!(peer.unreliable.recv().await.unwrap(), None);
    assert_eq!(peer.receive_all().await, Vec::<Bytes>::new());
}

#[tokio::test]
async fn a_session_whose_messages_nobody_reads_still_tells_its_peer() {
    let (mut closing, peer, _relay) = connected().await;
    let sent = messages(PACKET_CHANNEL_CAPACITY + 50, 10);
    send_all(&peer.session, &sent).await;
    while closing.reliable.rx.len() < PACKET_CHANNEL_CAPACITY {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(LATENCY * 2).await;

    closing.session.close().await.unwrap();

    timeout(Duration::from_secs(1), peer.session.closed())
        .await
        .expect("the peer should not have to time out");
    assert!(closing.receive_all().await == sent[..PACKET_CHANNEL_CAPACITY]);
}

#[tokio::test]
async fn a_closing_session_gives_up_on_a_peer_that_vanished() {
    let (sender, _peer, relay) = connected().await;
    relay.cut();
    send_all(&sender.session, &messages(3, 10)).await;

    sender.session.close().await.unwrap();
    assert!(sender.session.is_closed().await);

    timeout(LINGER + Duration::from_secs(1), sender.task_ended())
        .await
        .expect("the task should not wait for ever");
}

#[tokio::test]
async fn a_session_keeps_answering_after_its_reliable_receiver_is_dropped() {
    let (sender, receiver, _relay) = connected().await;
    drop(receiver.reliable);

    let unread = messages(20_000, 10);
    for sent in join_all(unread.iter().map(|m| sender.session.send(m.clone()))).await {
        sent.unwrap();
    }

    sender.session.close().await.unwrap();
    timeout(Duration::from_secs(5), sender.task_ended())
        .await
        .expect("everything should be acknowledged soon");
}

#[test]
fn a_program_that_waits_for_the_end_of_its_session_has_told_the_peer() {
    let runtime = || tokio::runtime::Runtime::new().unwrap();
    let (peers, leaving) = (runtime(), runtime());
    let (closing, mut peer, _relay) = peers.block_on(connected_on(leaving.handle()));

    leaving.block_on(async {
        closing.session.send(Bytes::from("bye")).await.unwrap();
        assert!(
            timeout(LATENCY, closing.session.finished()).await.is_err(),
            "finished before it was closed"
        );
        closing.session.close().await.unwrap();
        timeout(Duration::from_secs(5), closing.session.finished())
            .await
            .expect("the session should end");
    });
    drop(leaving);

    let received = peers
        .block_on(async { timeout(Duration::from_secs(1), peer.receive_all()).await })
        .expect("the peer should have been told");
    assert_eq!(received, [Bytes::from("bye")]);
}
