//! Two sessions joined by an in-memory link in virtual time whose packets a test can lose or delay.
use super::*;
use bytes::Bytes;
use std::net::Ipv4Addr;

const ONE_WAY: Duration = Duration::from_millis(40);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Offerer,
    Answerer,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Side::Offerer => Side::Answerer,
            Side::Answerer => Side::Offerer,
        }
    }

    fn addr(self) -> SocketAddr {
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 40300 + self as u16)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stun,
    Handshake,
    Alert,
    /// The sender's n-th encrypted record, which carries one SCTP packet each; counted from 1.
    Record(usize),
}

enum Fate {
    Deliver,
    Drop,
    Delay(Duration),
}

type Script = Box<dyn FnMut(Side, Kind) -> Fate>;

struct Peer {
    session: Session,
    wake: Option<Instant>,
    records: usize,
    ready: Option<Instant>,
    failed: Vec<Instant>,
    messages: Vec<(Channel, Vec<u8>)>,
}

impl Peer {
    fn new(session: Session) -> Self {
        Self {
            session,
            wake: None,
            records: 0,
            ready: None,
            failed: Vec::new(),
            messages: Vec::new(),
        }
    }
}

struct Link {
    now: Instant,
    peers: [Peer; 2],
    in_flight: Vec<(Instant, Side, Vec<u8>)>,
    script: Script,
}

impl Link {
    fn new(script: impl FnMut(Side, Kind) -> Fate + 'static) -> Self {
        let now = Instant::now();
        let (mut offerer, offer) = Session::new(Side::Offerer.addr(), true, now).unwrap();
        let (mut answerer, answer) = Session::new(Side::Answerer.addr(), false, now).unwrap();
        let offer = Description::parse(&offer.encode_full(offerer.local_candidates())).unwrap();
        let answer = Description::parse(&answer.encode_full(answerer.local_candidates())).unwrap();
        answerer
            .handle(SessionInput::RemoteDescription(offer.0, offer.1, now))
            .unwrap();
        offerer
            .handle(SessionInput::RemoteDescription(answer.0, answer.1, now))
            .unwrap();

        let mut link = Self {
            now,
            peers: [Peer::new(offerer), Peer::new(answerer)],
            in_flight: Vec::new(),
            script: Box::new(script),
        };
        link.collect(Side::Offerer);
        link.collect(Side::Answerer);
        link
    }

    /// A link that has lost nothing so far, with both sides ready.
    fn connected() -> Self {
        let mut link = Self::new(|_, _| Fate::Deliver);
        link.run_until(Duration::from_secs(5), |link| {
            link.peers.iter().all(|peer| peer.ready.is_some())
        });
        assert!(link.peers.iter().all(|peer| peer.ready.is_some()));
        link
    }

    fn peer(&mut self, side: Side) -> &mut Peer {
        &mut self.peers[side as usize]
    }

    fn send(&mut self, from: Side, channel: Channel, data: &[u8]) {
        let input = SessionInput::Send(channel, Bytes::copy_from_slice(data), self.now);
        self.peer(from).session.handle(input).unwrap();
        self.wake(from);
    }

    fn close(&mut self, side: Side) {
        let now = self.now;
        self.peer(side).session.close(now);
        self.collect(side);
    }

    fn wake(&mut self, side: Side) {
        self.peer(side).wake = None;
        let input = SessionInput::Timeout(self.now);
        self.peer(side).session.handle(input).unwrap();
        self.collect(side);
    }

    fn collect(&mut self, side: Side) {
        let now = self.now;
        while let Some(output) = self.peer(side).session.poll() {
            let peer = &mut self.peers[side as usize];
            match output {
                SessionOutput::Send(data, _) => {
                    let kind = match data[0] {
                        0..=3 => Kind::Stun,
                        23 => {
                            peer.records += 1;
                            Kind::Record(peer.records)
                        }
                        21 => Kind::Alert,
                        _ => Kind::Handshake,
                    };
                    let late = match (self.script)(side, kind) {
                        Fate::Deliver => Duration::ZERO,
                        Fate::Delay(late) => late,
                        Fate::Drop => continue,
                    };
                    self.in_flight
                        .push((now + ONE_WAY + late, side.other(), data));
                }
                SessionOutput::Event(SessionEvent::Ready) => peer.ready = Some(now),
                SessionOutput::Event(SessionEvent::Failed) => peer.failed.push(now),
                SessionOutput::Message(channel, data) => peer.messages.push((channel, data)),
                SessionOutput::Wait(wait) => peer.wake = Some(now + wait),
            }
        }
    }

    fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&Self) -> bool) {
        let limit = self.now + limit;
        while !done(self) {
            let arrival = self.in_flight.iter().map(|(at, ..)| *at).min();
            let wakes = self.peers.iter().filter_map(|peer| peer.wake);
            let Some(next) = wakes.chain(arrival).min().filter(|next| *next <= limit) else {
                self.now = limit;
                return;
            };
            self.now = self.now.max(next);

            for side in [Side::Offerer, Side::Answerer] {
                let now = self.now;
                let arrived =
                    |(at, to, _): &mut (Instant, Side, Vec<u8>)| *at <= now && *to == side;
                for (_, _, data) in self.in_flight.extract_if(.., arrived).collect::<Vec<_>>() {
                    let packet = SessionInput::Packet(data.into(), side.other().addr(), now);
                    self.peer(side).session.handle(packet).unwrap();
                    self.wake(side);
                }
                if self.peer(side).wake.is_some_and(|wake| wake <= now) {
                    self.wake(side);
                }
            }
        }
    }

    fn run_for(&mut self, duration: Duration) {
        self.run_until(duration, |_| false);
    }
}

/// The offerer opens the channels in the same flight as its COOKIE-ACK, its second record.
#[test]
fn channels_opened_before_the_cookie_ack_arrives_still_become_ready() {
    let cookie_retransmission = Duration::from_millis(1000) + ONE_WAY;
    let late = Duration::from_millis(300);
    for (fate, ready_after) in [
        (
            (|_| Fate::Drop) as fn(Duration) -> Fate,
            cookie_retransmission,
        ),
        (Fate::Delay, ONE_WAY + late),
    ] {
        let mut link = Link::new(move |from, kind| match (from, kind) {
            (Side::Offerer, Kind::Record(2)) => fate(late),
            _ => Fate::Deliver,
        });
        link.run_until(Duration::from_secs(5), |link| link.peers[0].ready.is_some());
        let offerer_ready = link.now;
        link.send(Side::Offerer, Channel::Reliable, b"first");
        link.send(Side::Offerer, Channel::Reliable, b"second");
        link.run_for(Duration::from_secs(3));

        let answerer = link.peer(Side::Answerer);
        assert_eq!(answerer.ready, Some(offerer_ready + ready_after));
        assert_eq!(
            answerer.messages,
            [
                (Channel::Reliable, b"first".to_vec()),
                (Channel::Reliable, b"second".to_vec())
            ]
        );
    }
}

/// Both opens travel in the offerer's third record.
#[test]
fn data_that_overtakes_the_channel_open_is_delivered_after_it() {
    let mut link = Link::new(|from, kind| match (from, kind) {
        (Side::Offerer, Kind::Record(3)) => Fate::Drop,
        _ => Fate::Deliver,
    });
    link.run_until(Duration::from_secs(5), |link| link.peers[0].ready.is_some());
    link.send(Side::Offerer, Channel::Reliable, b"first");
    link.send(Side::Offerer, Channel::Unreliable, b"unreliable");
    link.send(Side::Offerer, Channel::Reliable, b"second");

    link.run_for(ONE_WAY);
    let answerer = &link.peer(Side::Answerer).session;
    assert_eq!(answerer.channels.unopened, [1, 3]);

    link.run_for(Duration::from_secs(3));
    let answerer = link.peer(Side::Answerer);
    assert!(answerer.ready.is_some());
    assert!(answerer.session.channels.unopened.is_empty());
    assert_eq!(
        answerer.messages,
        [
            (Channel::Reliable, b"first".to_vec()),
            (Channel::Reliable, b"second".to_vec()),
            (Channel::Unreliable, b"unreliable".to_vec())
        ]
    );
}

fn write_on_stray_streams(link: &mut Link, streams: &[StreamId], data: &[u8]) {
    let now = link.now;
    let session = &mut link.peer(Side::Offerer).session;
    let assoc = session.sctp.as_mut().unwrap().association_mut().unwrap();
    for id in streams {
        let _ = assoc.open_stream(*id, PayloadProtocolIdentifier::Binary);
        let mut stream = assoc.stream(*id).unwrap();
        stream.write(now, data).unwrap();
    }
    link.wake(Side::Offerer);
}

#[test]
fn streams_that_never_open_a_channel_are_bounded_and_then_forgotten() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    let strays: Vec<StreamId> = (100..120).collect();

    link.script = Box::new(|_, _| Fate::Drop);
    write_on_stray_streams(&mut link, &strays, b"not an open");
    link.script = Box::new(|_, _| Fate::Deliver);
    write_on_stray_streams(&mut link, &strays, b"more");
    link.run_for(ONE_WAY);
    let answerer = &link.peer(Side::Answerer).session;
    assert_eq!(answerer.channels.unopened, strays[..MAX_UNOPENED_STREAMS]);

    link.run_for(Duration::from_secs(3));
    let answerer = &link.peer(Side::Answerer).session;
    assert!(answerer.channels.unopened.is_empty());

    link.send(Side::Offerer, Channel::Reliable, b"still open");
    link.run_for(ONE_WAY);
    assert_eq!(
        link.peer(Side::Answerer).messages,
        [(Channel::Reliable, b"still open".to_vec())]
    );
}

#[test]
fn buffered_amount_counts_exactly_what_is_not_acknowledged() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    let sender = Side::Answerer;
    assert_eq!(link.peer(sender).session.buffered_amount(), 0);

    let lost = link.peer(sender).records + 2;
    link.script = Box::new(move |from, kind| match (from, kind) {
        (Side::Answerer, Kind::Record(n)) if n == lost => Fate::Drop,
        _ => Fate::Deliver,
    });
    link.send(sender, Channel::Reliable, &[1; 100]);
    link.send(sender, Channel::Reliable, &[2; 200]);
    link.send(sender, Channel::Unreliable, &[3; 300]);
    link.send(sender, Channel::Reliable, &[4; 400]);
    assert_eq!(link.peer(sender).session.buffered_amount(), 1004);

    link.run_for(Duration::from_millis(500));
    assert_eq!(link.peer(sender).session.buffered_amount(), 201);

    link.run_for(Duration::from_secs(2));
    assert_eq!(link.peer(sender).session.buffered_amount(), 0);
    assert_eq!(link.peer(sender.other()).messages.len(), 4);
}

#[test]
fn nothing_counts_as_buffered_once_the_session_has_failed() {
    let mut link = Link::connected();
    link.script = Box::new(|_, _| Fate::Drop);
    link.send(Side::Answerer, Channel::Reliable, b"never acknowledged");
    link.run_until(Duration::from_secs(60), |link| {
        link.peers.iter().all(|peer| !peer.failed.is_empty())
    });
    assert_eq!(link.peer(Side::Answerer).session.buffered_amount(), 0);
}

#[test]
fn buffered_amount_includes_what_the_congestion_window_holds_back() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    link.send(Side::Answerer, Channel::Reliable, &[7; 1_000_000]);
    let mut previous = link.peer(Side::Answerer).session.buffered_amount();
    assert_eq!(previous, 1_000_100);

    let mut steps = 0;
    while previous > 0 {
        link.run_for(ONE_WAY);
        let amount = link.peer(Side::Answerer).session.buffered_amount();
        assert!(amount <= previous);
        previous = amount;
        steps += 1;
        assert!(steps < 1000);
    }
    assert!(steps > 4);
    let received = &link.peer(Side::Offerer).messages;
    assert_eq!(received, &[(Channel::Reliable, vec![7; 1_000_000])]);
}

/// A driver that sleeps on the last `Wait` would otherwise acknowledge up to two seconds late.
#[test]
fn a_packet_that_starts_an_earlier_timer_shortens_the_wait() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    link.send(Side::Offerer, Channel::Reliable, b"acknowledge this");
    let now = link.now;
    let (.., data) = link.in_flight.pop().unwrap();
    assert_eq!(data[0], 23);

    let answerer = &mut link.peer(Side::Answerer).session;
    let packet = SessionInput::Packet(data.into(), Side::Offerer.addr(), now);
    answerer.handle(packet).unwrap();
    let waits: Vec<_> = std::iter::from_fn(|| answerer.poll())
        .filter_map(|output| match output {
            SessionOutput::Wait(wait) => Some(wait),
            _ => None,
        })
        .collect();
    assert_eq!(waits, [Duration::from_millis(200)]);
}

#[test]
fn either_goodbye_alone_ends_the_peer_at_once() {
    for closer in [Side::Offerer, Side::Answerer] {
        for lost in ["nothing", "the abort", "the alert"] {
            let mut link = Link::connected();
            link.run_for(Duration::from_secs(1));
            link.script = Box::new(move |_, kind| match (kind, lost) {
                (Kind::Record(_), "the abort") | (Kind::Alert, "the alert") => Fate::Drop,
                _ => Fate::Deliver,
            });
            let closed_at = link.now;
            link.close(closer);
            link.run_for(Duration::from_secs(60));

            let peer = link.peer(closer.other());
            assert_eq!(
                peer.failed,
                [closed_at + ONE_WAY],
                "{closer:?}, lost {lost}"
            );
            assert!(link.peer(closer).failed.is_empty());
        }
    }
}

#[test]
fn a_closed_session_says_goodbye_once_and_then_nothing() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    let now = link.now;
    let session = &mut link.peer(Side::Answerer).session;
    let data = Bytes::from_static(b"unsent");
    session.close(now);
    let goodbye: Vec<_> = std::iter::from_fn(|| session.poll()).collect();
    assert!(matches!(
        goodbye[..],
        [SessionOutput::Send(..), SessionOutput::Send(..)]
    ));

    session.close(now);
    let send = SessionInput::Send(Channel::Reliable, data, now);
    assert!(session.handle(send).is_err());
    let later = now + Duration::from_secs(60);
    session.handle(SessionInput::Timeout(later)).unwrap();
    assert!(session.poll().is_none());
    assert_eq!(session.buffered_amount(), 0);
}

#[test]
fn closing_after_the_buffer_has_drained_loses_nothing() {
    let mut link = Link::connected();
    let mut packets = 0;
    link.script = Box::new(move |_, kind| {
        packets += usize::from(matches!(kind, Kind::Record(_)));
        if packets % 5 == 4 {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    link.send(Side::Answerer, Channel::Reliable, &[1; 50_000]);
    link.send(Side::Answerer, Channel::Reliable, b"bye");
    while link.peer(Side::Answerer).session.buffered_amount() > 0 {
        link.run_for(Duration::from_millis(50));
    }
    link.close(Side::Answerer);
    link.run_for(Duration::from_secs(1));
    let offerer = link.peer(Side::Offerer);
    assert_eq!(offerer.messages.len(), 2);
    assert_eq!(offerer.messages[1], (Channel::Reliable, b"bye".to_vec()));
}

#[test]
fn closing_at_any_point_of_the_join_is_harmless() {
    for closer in [Side::Offerer, Side::Answerer] {
        for after in (0..1500).step_by(40) {
            let mut link = Link::new(|_, _| Fate::Deliver);
            link.run_for(Duration::from_millis(after));
            link.close(closer);
            assert!(link.peer(closer).session.poll().is_none());
            link.run_for(Duration::from_secs(60));
            assert!(link.peer(closer).failed.is_empty());
            assert_eq!(
                link.peer(closer.other()).failed.len(),
                1,
                "{closer:?} {after}"
            );
        }
    }
}

/// The abort finds an association without a single stream, of which rtc-sctp reports nothing.
#[test]
fn an_abort_before_any_channel_is_open_ends_the_peer() {
    let mut link = Link::new(|from, kind| match (from, kind) {
        (Side::Offerer, Kind::Record(3) | Kind::Alert) => Fate::Drop,
        _ => Fate::Deliver,
    });
    link.run_until(Duration::from_secs(5), |link| link.peers[0].ready.is_some());
    let closed_at = link.now;
    link.close(Side::Offerer);
    link.run_for(Duration::from_secs(1));
    assert_eq!(link.peer(Side::Answerer).failed, [closed_at + ONE_WAY]);
}

#[test]
fn a_forged_close_notify_does_not_end_the_session() {
    const PLAINTEXT: [u8; 15] = [21, 254, 253, 0, 0, 0, 0, 0, 0, 1, 0, 0, 2, 1, 0];
    let mut link = Link::connected();
    for to in [Side::Offerer, Side::Answerer] {
        link.in_flight.push((link.now, to, PLAINTEXT.to_vec()));
    }
    link.run_for(ONE_WAY);
    link.send(Side::Offerer, Channel::Reliable, b"unharmed");
    link.run_for(ONE_WAY);
    assert_eq!(link.peer(Side::Answerer).messages.len(), 1);
    assert!(link.peers.iter().all(|peer| peer.failed.is_empty()));
}

/// Retransmissions run 1, 3, 7, 15, 31, 63 and 123 seconds after the loss.
#[test]
fn a_message_is_retransmitted_until_it_arrives() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    link.script = Box::new(|_, kind| match kind {
        Kind::Record(_) => Fate::Drop,
        _ => Fate::Deliver,
    });
    link.send(Side::Answerer, Channel::Reliable, b"persistent");
    link.run_for(Duration::from_secs(70));
    link.script = Box::new(|_, _| Fate::Deliver);
    link.run_for(Duration::from_secs(60));

    let offerer = link.peer(Side::Offerer);
    assert!(offerer.failed.is_empty());
    assert_eq!(
        offerer.messages,
        [(Channel::Reliable, b"persistent".to_vec())]
    );
    assert_eq!(link.peer(Side::Answerer).session.buffered_amount(), 0);
}

#[test]
fn an_outage_of_twelve_seconds_loses_neither_session_nor_messages() {
    for outage in [6, 12] {
        let mut link = Link::connected();
        link.run_for(Duration::from_secs(1));
        link.script = Box::new(|_, _| Fate::Drop);
        for _ in 0..outage {
            link.send(Side::Offerer, Channel::Reliable, b"from the offerer");
            link.send(Side::Answerer, Channel::Reliable, b"from the answerer");
            link.run_for(Duration::from_secs(1));
        }
        link.script = Box::new(|_, _| Fate::Deliver);
        link.run_for(Duration::from_secs(outage));

        for peer in &link.peers {
            assert!(peer.failed.is_empty(), "outage of {outage} s");
            assert_eq!(peer.messages.len() as u64, outage);
        }
    }
}

#[test]
fn a_peer_that_vanishes_fails_the_session_once() {
    let mut link = Link::connected();
    link.run_for(Duration::from_secs(1));
    let vanished_at = link.now;
    link.script = Box::new(|_, _| Fate::Drop);
    link.run_for(Duration::from_secs(120));
    for peer in &link.peers {
        assert_eq!(peer.failed.len(), 1);
        let after = peer.failed[0] - vanished_at;
        assert!((13..=17).contains(&after.as_secs()), "after {after:?}");
    }
}
