use bevy_platform::cell::SyncCell;
use nethernet::connection::{Connection, ConnectionInput};
use nethernet::error::ProtocolError;
use nethernet::protocol::Signal;
use nethernet::sans::Sans;
use nethernet::session::{Channel, SessionEvent, SessionOutput};
use nethernet::util::stun;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const MAX_DATAGRAMS_PER_CALL: usize = 4096;

const RTT_REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Longest time a closed session keeps delivering what it was sent. SCTP repeats a lost packet
/// after 1, 3 and 7 seconds, so this leaves room for a packet that is lost three times.
const CLOSE_LINGER: Duration = Duration::from_secs(10);

pub(crate) enum ConnectionEvent {
    Ready(Option<SocketAddr>),
    Rtt(Duration),
    Message(Channel, Box<[u8]>),
    Failed,
}

/// Addresses besides the selected one that a session may receive from.
const MAX_VERIFIED_ADDRS: usize = 8;

/// Sessions that may share one address, as each of them has to look at every packet from there.
const MAX_SESSIONS_PER_ADDR: usize = 4;

/// The STUN message type of a binding request.
const BINDING_REQUEST: [u8; 2] = [0x00, 0x01];

/// Tells a session from an earlier one of the same id that is still closing.
type EntryKey = u64;

struct Entry<K> {
    id: K,
    connection: SyncCell<Connection>,
    local_ufrag: String,
    remote_addr: Option<SocketAddr>,
    wait: Instant,
    ready: bool,
    /// Set once the session is closed: when to stop delivering.
    close_by: Option<Instant>,
    reported_rtt: Option<Duration>,
    rtt_reported_at: Option<Instant>,
}

impl<K> Entry<K> {
    /// Sends what a closed session has queued, drops what it received, and returns whether there
    /// is anything left to wait for.
    fn drain(&mut self, socket: &UdpSocket, close_by: Instant, now: Instant) -> bool {
        let mut failed = false;
        while let Some(output) = self.connection.get().poll() {
            match output {
                SessionOutput::Send(data, to) => {
                    let _ = socket.send_to(&data, to);
                }
                SessionOutput::Event(SessionEvent::Failed) => failed = true,
                SessionOutput::Wait(wait) => self.wait = now + wait,
                SessionOutput::Event(SessionEvent::Ready) | SessionOutput::Message(..) => {}
            }
        }
        self.ready && !failed && now < close_by && self.connection.get().buffered_amount() > 0
    }

    fn say_goodbye(&mut self, socket: &UdpSocket) {
        self.connection.get().close(Instant::now());
        while let Some(SessionOutput::Send(data, to)) = self.connection.get().poll() {
            let _ = socket.send_to(&data, to);
        }
    }
}

pub(crate) struct SessionPool<K> {
    socket: UdpSocket,
    buf: Box<[u8]>,
    /// The sessions that are open or closing; `keys` finds the open ones.
    entries: HashMap<EntryKey, Entry<K>>,
    keys: HashMap<K, EntryKey>,
    next_key: EntryKey,
    router: Router<EntryKey>,
}

impl<K> Drop for SessionPool<K> {
    fn drop(&mut self) {
        for entry in self.entries.values_mut() {
            entry.say_goodbye(&self.socket);
        }
    }
}

impl<K> SessionPool<K>
where
    K: Eq + Hash + Clone,
{
    pub(crate) fn new(socket: UdpSocket) -> std::io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket,
            buf: vec![0u8; 65536].into_boxed_slice(),
            entries: HashMap::new(),
            keys: HashMap::new(),
            next_key: 0,
            router: Router::default(),
        })
    }

    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Closes the session that had this id before, if there is one.
    pub(crate) fn add(&mut self, id: K, connection: Connection, local_ufrag: String) {
        self.close(&id);
        let key = self.next_key;
        self.next_key += 1;
        self.router.register_ufrag(local_ufrag.clone(), key);
        self.keys.insert(id.clone(), key);
        self.entries.insert(
            key,
            Entry {
                id,
                connection: SyncCell::new(connection),
                local_ufrag,
                remote_addr: None,
                wait: Instant::now(),
                ready: false,
                close_by: None,
                reported_rtt: None,
                rtt_reported_at: None,
            },
        );
    }

    /// Takes the session out of use. A ready one still delivers what it was sent, in later calls of
    /// `drive` and for at most `CLOSE_LINGER`. Then the peer is told, at once if nothing is left.
    pub(crate) fn close(&mut self, id: &K) {
        let Some(key) = self.keys.remove(id) else {
            return;
        };
        let Some(entry) = self.entries.get_mut(&key) else {
            return;
        };
        let now = Instant::now();
        let close_by = now + CLOSE_LINGER;
        entry.close_by = Some(close_by);
        if entry.drain(&self.socket, close_by, now) {
            entry.wait = now;
            self.router.retire(&key, entry.remote_addr);
        } else {
            self.finish(key);
        }
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.entries.values().any(|entry| entry.close_by.is_some())
    }

    fn finish(&mut self, key: EntryKey) {
        if let Some(mut entry) = self.entries.remove(&key) {
            entry.say_goodbye(&self.socket);
            self.router
                .release(&key, &entry.local_ufrag, entry.remote_addr);
            if self.keys.get(&entry.id) == Some(&key) {
                self.keys.remove(&entry.id);
            }
        }
    }

    fn open_mut(&mut self, id: &K) -> Option<&mut Entry<K>> {
        self.entries.get_mut(self.keys.get(id)?)
    }

    pub(crate) fn signal(&mut self, id: K, signal: &Signal) {
        if let Some(entry) = self.open_mut(&id)
            && let Err(e) = entry
                .connection
                .get()
                .handle(ConnectionInput::Signal(signal.clone(), Instant::now()))
        {
            tracing::debug!("signal handling error: {e}");
        }
    }

    pub(crate) fn send(
        &mut self,
        id: K,
        channel: Channel,
        data: Box<[u8]>,
    ) -> Result<(), ProtocolError> {
        let entry = self
            .open_mut(&id)
            .ok_or_else(|| ProtocolError::Other("unknown session".to_string()))?;
        let input = ConnectionInput::Send(channel, data.into(), Instant::now());
        entry.connection.get().handle(input)
    }

    pub(crate) fn connection_id(&mut self, id: &K) -> Option<u64> {
        Some(self.open_mut(id)?.connection.get().connection_id())
    }

    pub(crate) fn buffered_amount(&mut self, id: &K) -> Option<usize> {
        let entry = self.open_mut(id)?;
        Some(entry.connection.get().buffered_amount())
    }

    pub(crate) fn next_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        self.entries
            .values()
            .flat_map(|entry| entry.close_by.into_iter().chain([entry.wait]))
            .map(|due| due.saturating_duration_since(now))
            .min()
    }

    pub(crate) fn drive(&mut self, events: &mut Vec<(K, ConnectionEvent)>) {
        self.receive();
        self.advance(events);
    }

    fn receive(&mut self) {
        for _ in 0..MAX_DATAGRAMS_PER_CALL {
            let (len, from) = match self.socket.recv_from(&mut self.buf) {
                Ok(received) => received,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => {
                    tracing::debug!("recv error: {e}");
                    continue;
                }
            };
            for key in self.router.route(from, &self.buf[..len]) {
                if let Some(entry) = self.entries.get_mut(&key) {
                    let input =
                        ConnectionInput::Packet(self.buf[..len].into(), from, Instant::now());
                    match entry.connection.get().handle(input) {
                        // ICE fails a request that lacks the session's credentials. Of other STUN
                        // messages it accepts some without having checked them.
                        Ok(()) if self.buf[..len].starts_with(&BINDING_REQUEST) => {
                            self.router.verified(from, &key);
                        }
                        Ok(()) => {}
                        Err(e) => tracing::debug!("packet handling error: {e}"),
                    }
                }
            }
        }
    }

    fn advance(&mut self, events: &mut Vec<(K, ConnectionEvent)>) {
        let now = Instant::now();
        let mut closed = Vec::new();
        let mut failed = Vec::new();
        for (&key, entry) in self.entries.iter_mut() {
            if let Err(e) = entry.connection.get().handle(ConnectionInput::Timeout(now)) {
                tracing::debug!("timeout handling error: {e}");
            }

            if let Some(close_by) = entry.close_by {
                if !entry.drain(&self.socket, close_by, now) {
                    closed.push(key);
                }
                continue;
            }
            let id = &entry.id;

            if entry.remote_addr.is_none()
                && let Some(addr) = entry.connection.get().remote_addr()
            {
                entry.remote_addr = Some(addr);
                self.router.claim_addr(addr, &key);
            }

            while let Some(output) = entry.connection.get().poll() {
                match output {
                    SessionOutput::Send(data, to) => {
                        if entry.remote_addr.is_none() {
                            self.router.note_sent(to, &key);
                        }
                        let _ = self.socket.send_to(&data, to);
                    }
                    SessionOutput::Event(SessionEvent::Ready) => {
                        entry.ready = true;
                        let ready = ConnectionEvent::Ready(entry.connection.get().remote_addr());
                        events.push((id.clone(), ready));
                    }
                    SessionOutput::Event(SessionEvent::Failed) => failed.push((key, id.clone())),
                    SessionOutput::Message(channel, data) => {
                        let message = ConnectionEvent::Message(channel, data.into_boxed_slice());
                        events.push((id.clone(), message));
                    }
                    SessionOutput::Wait(wait) => entry.wait = now + wait,
                }
            }

            if let Some(rtt) = entry.connection.get().rtt()
                && entry.reported_rtt != Some(rtt)
                && entry
                    .rtt_reported_at
                    .is_none_or(|at| now.saturating_duration_since(at) >= RTT_REPORT_INTERVAL)
            {
                entry.reported_rtt = Some(rtt);
                entry.rtt_reported_at = Some(now);
                events.push((id.clone(), ConnectionEvent::Rtt(rtt)));
            }
        }

        for key in closed {
            self.finish(key);
        }
        for (key, id) in failed {
            self.finish(key);
            events.push((id, ConnectionEvent::Failed));
        }
    }
}

struct Router<K> {
    by_addr: HashMap<SocketAddr, K>,
    /// Sessions that receive what comes from an address without keeping others from claiming it:
    /// those that ICE has verified to use it, and the former holder while it is closing.
    sharing: HashMap<SocketAddr, HashSet<K>>,
    provisional: HashMap<SocketAddr, HashSet<K>>,
    by_ufrag: HashMap<String, K>,
}

impl<K> Default for Router<K> {
    fn default() -> Self {
        Self {
            by_addr: HashMap::new(),
            sharing: HashMap::new(),
            provisional: HashMap::new(),
            by_ufrag: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash + Clone> Router<K> {
    fn route(&self, from: SocketAddr, datagram: &[u8]) -> Vec<K> {
        let is_stun = stun::is_stun(datagram);
        if is_stun
            && let Some(ufrag) = stun::local_ufrag(datagram)
            && let Some(id) = self.by_ufrag.get(&ufrag)
        {
            return vec![id.clone()];
        }
        let mut ids = Vec::new();
        if let Some(id) = self.by_addr.get(&from) {
            ids.push(id.clone());
        } else if is_stun {
            ids.extend(self.provisional.get(&from).into_iter().flatten().cloned());
        }
        for id in self.sharing.get(&from).into_iter().flatten() {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        ids
    }

    fn register_ufrag(&mut self, ufrag: String, id: K) {
        self.by_ufrag.insert(ufrag, id);
    }

    fn claim_addr(&mut self, addr: SocketAddr, id: &K) {
        self.by_addr.entry(addr).or_insert_with(|| id.clone());
    }

    fn note_sent(&mut self, addr: SocketAddr, id: &K) {
        self.provisional.entry(addr).or_default().insert(id.clone());
    }

    /// A peer with several network interfaces may send from another address than the one that was
    /// selected. Once a check from there has passed, the session receives everything from it.
    fn verified(&mut self, addr: SocketAddr, id: &K) {
        let of_addr = self.sharing.get(&addr);
        if of_addr.is_some_and(|ids| ids.contains(id) || ids.len() >= MAX_SESSIONS_PER_ADDR) {
            return;
        }
        let of_session = self.sharing.values().filter(|ids| ids.contains(id));
        if of_session.count() < MAX_VERIFIED_ADDRS {
            self.sharing.entry(addr).or_default().insert(id.clone());
        }
    }

    /// Gives up the claim on `addr`, but keeps receiving from there until `release`.
    fn retire(&mut self, id: &K, addr: Option<SocketAddr>) {
        if let Some(addr) = addr
            && self.by_addr.get(&addr) == Some(id)
        {
            self.by_addr.remove(&addr);
            self.sharing.entry(addr).or_default().insert(id.clone());
        }
    }

    fn release(&mut self, id: &K, ufrag: &str, addr: Option<SocketAddr>) {
        self.by_ufrag.remove(ufrag);
        if let Some(addr) = addr
            && self.by_addr.get(&addr) == Some(id)
        {
            self.by_addr.remove(&addr);
        }
        for by_addr in [&mut self.sharing, &mut self.provisional] {
            by_addr.retain(|_, ids| {
                ids.remove(id);
                !ids.is_empty()
            });
        }
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;
    use nethernet::connection::IceMode;
    use nethernet::session::Session;
    use std::collections::VecDeque;

    type Outbox = VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn a_second_session_cannot_take_a_claimed_address() {
        let mut router = Router::default();
        router.claim_addr(addr(1), &"victim");
        router.claim_addr(addr(1), &"hostile");

        assert_eq!(router.route(addr(1), &[]), vec!["victim"]);
    }

    #[test]
    fn removing_a_session_leaves_another_sessions_address() {
        let mut router = Router::default();
        router.claim_addr(addr(1), &"victim");
        router.release(&"hostile", "x", Some(addr(1)));

        assert_eq!(router.route(addr(1), &[]), vec!["victim"]);

        router.release(&"victim", "y", Some(addr(1)));
        assert_eq!(router.route(addr(1), &[]), Vec::<&str>::new());
    }

    const BINDING_RESPONSE: [u8; 20] = [
        0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];

    fn sorted(mut ids: Vec<&'static str>) -> Vec<&'static str> {
        ids.sort();
        ids
    }

    #[test]
    fn a_hostile_session_that_noted_an_address_first_does_not_hide_the_reply_from_the_victim() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"hostile");
        router.note_sent(addr(1), &"victim");

        let routed = sorted(router.route(addr(1), &BINDING_RESPONSE));
        assert_eq!(routed, vec!["hostile", "victim"]);
    }

    #[test]
    fn a_non_stun_datagram_from_a_provisional_address_reaches_no_session() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"first");
        router.note_sent(addr(1), &"second");

        assert!(router.route(addr(1), b"dtls or sctp bytes").is_empty());
    }

    #[test]
    fn a_selected_session_receives_non_stun_from_its_selected_address() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"hostile");
        router.claim_addr(addr(1), &"victim");

        assert_eq!(router.route(addr(1), b"dtls or sctp bytes"), vec!["victim"]);
    }

    #[test]
    fn releasing_a_session_removes_only_its_own_provisional_membership() {
        let mut router = Router::default();
        router.note_sent(addr(1), &"first");
        router.note_sent(addr(1), &"second");

        router.release(&"second", "x", None);
        assert_eq!(router.route(addr(1), &BINDING_RESPONSE), vec!["first"]);
        router.release(&"first", "y", None);
        assert!(router.route(addr(1), &BINDING_RESPONSE).is_empty());
        assert!(router.provisional.is_empty());
    }

    #[test]
    fn a_verified_address_is_shared_with_the_session_that_claimed_it() {
        let mut router = Router::default();
        router.verified(addr(1), &"early");
        router.claim_addr(addr(1), &"holder");
        router.verified(addr(1), &"late");
        router.verified(addr(2), &"holder");

        let routed = sorted(router.route(addr(1), b"dtls or sctp bytes"));
        assert_eq!(routed, vec!["early", "holder", "late"]);
        assert_eq!(router.route(addr(2), b"dtls or sctp bytes"), vec!["holder"]);

        router.release(&"holder", "x", Some(addr(1)));
        let routed = sorted(router.route(addr(1), b"dtls or sctp bytes"));
        assert_eq!(routed, vec!["early", "late"]);
        assert!(router.route(addr(2), b"dtls or sctp bytes").is_empty());
    }

    #[test]
    fn a_session_receives_from_a_limited_number_of_verified_addresses() {
        let mut router = Router::default();
        for port in 1..=100 {
            router.verified(addr(port), &"many");
            router.verified(addr(port), &"many");
        }
        router.verified(addr(100), &"other");

        assert_eq!(router.sharing.len(), MAX_VERIFIED_ADDRS + 1);
        assert_eq!(router.route(addr(1), b"dtls or sctp bytes"), vec!["many"]);
        assert_eq!(router.route(addr(100), b"dtls or sctp bytes"), ["other"]);
    }

    #[test]
    fn a_limited_number_of_sessions_share_an_address() {
        let mut router = Router::default();
        router.claim_addr(addr(1), &0);
        for id in 0..100 {
            router.verified(addr(1), &id);
        }
        assert_eq!(
            router.route(addr(1), b"dtls or sctp bytes").len(),
            MAX_SESSIONS_PER_ADDR
        );

        router.release(&0, "x", Some(addr(1)));
        router.claim_addr(addr(1), &100);
        assert!(router.route(addr(1), b"dtls or sctp bytes").contains(&100));
    }

    struct Peer {
        connection: Connection,
        router: Router<u8>,
        selected: bool,
        ready: bool,
        local: SocketAddr,
    }

    impl Peer {
        fn new(connection: Connection, ufrag: String, local: SocketAddr) -> Self {
            let mut router = Router::default();
            router.register_ufrag(ufrag, 0);
            Self {
                connection,
                router,
                selected: false,
                ready: false,
                local,
            }
        }

        fn pump(&mut self, now: Instant, outbox: &mut Outbox) {
            self.connection
                .handle(ConnectionInput::Timeout(now))
                .unwrap();
            if !self.selected
                && let Some(selected) = self.connection.remote_addr()
            {
                self.selected = true;
                self.router.claim_addr(selected, &0);
            }
            while let Some(output) = self.connection.poll() {
                match output {
                    SessionOutput::Send(data, to) => {
                        if !self.selected {
                            self.router.note_sent(to, &0);
                        }
                        outbox.push_back((self.local, to, data));
                    }
                    SessionOutput::Event(SessionEvent::Ready) => self.ready = true,
                    _ => {}
                }
            }
        }

        fn receive(&mut self, from: SocketAddr, data: Vec<u8>, now: Instant) {
            if !self.router.route(from, &data).is_empty() {
                let _ = self
                    .connection
                    .handle(ConnectionInput::Packet(data.into(), from, now));
            }
        }
    }

    #[test]
    fn two_sessions_become_ready_through_the_shared_socket_routing() {
        let mut now = Instant::now();
        let (client_session, client_description) = Session::new(addr(40200), true, now).unwrap();
        let client_ufrag = client_description.ice.ufrag.clone();
        let (client, offers) = Connection::connect(
            client_session,
            client_description,
            7,
            "net".to_string(),
            IceMode::Full,
        );
        let offer = offers.into_iter().next().unwrap();

        let (server_session, server_description) = Session::new(addr(40201), false, now).unwrap();
        let server_ufrag = server_description.ice.ufrag.clone();
        let (remote_description, remote_candidates) = Connection::parse_offer(&offer).unwrap();
        let (server, answers) = Connection::accept(
            server_session,
            server_description,
            &offer,
            remote_description,
            remote_candidates,
            IceMode::Full,
            now,
        )
        .unwrap();
        let answer = answers.into_iter().next().unwrap();

        let mut client = Peer::new(client, client_ufrag, addr(40200));
        client
            .connection
            .handle(ConnectionInput::Signal(answer, now))
            .unwrap();
        let mut server = Peer::new(server, server_ufrag, addr(40201));

        let mut outbox = Outbox::new();
        for _ in 0..5000 {
            client.pump(now, &mut outbox);
            server.pump(now, &mut outbox);
            let progressed = !outbox.is_empty();
            while let Some((from, to, data)) = outbox.pop_front() {
                if to == client.local {
                    client.receive(from, data, now);
                } else {
                    server.receive(from, data, now);
                }
            }
            if client.ready && server.ready {
                break;
            }
            if !progressed {
                now += Duration::from_millis(5);
            }
        }

        assert!(client.ready, "client never became ready");
        assert!(server.ready, "server never became ready");
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use nethernet::connection::IceMode;
    use nethernet::session::Session;
    use std::net::Ipv4Addr;

    struct Side {
        pool: SessionPool<u32>,
        ready: Vec<u32>,
        failed: Vec<u32>,
        messages: Vec<(u32, Vec<u8>)>,
    }

    impl Side {
        fn new() -> Self {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            Self {
                pool: SessionPool::new(socket).unwrap(),
                ready: Vec::new(),
                failed: Vec::new(),
                messages: Vec::new(),
            }
        }

        fn drive(&mut self) {
            let mut events = Vec::new();
            self.pool.drive(&mut events);
            for (id, event) in events {
                match event {
                    ConnectionEvent::Ready(_) => self.ready.push(id),
                    ConnectionEvent::Failed => self.failed.push(id),
                    ConnectionEvent::Message(_, data) => self.messages.push((id, data.into())),
                    ConnectionEvent::Rtt(_) => {}
                }
            }
        }

        /// Like a crash after which the same socket is used again.
        fn forget_everything(&mut self) {
            for (key, entry) in self.pool.entries.drain() {
                let router = &mut self.pool.router;
                router.release(&key, &entry.local_ufrag, entry.remote_addr);
            }
            self.pool.keys.clear();
        }

        fn send(&mut self, id: u32, data: &[u8]) {
            self.pool.send(id, Channel::Reliable, data.into()).unwrap();
        }
    }

    fn dial(client: &mut Side, client_id: u32, server: &mut Side, server_id: u32) {
        let (offerer, ufrag) = offer(client.pool.local_addr().unwrap(), server, server_id);
        client.pool.add(client_id, offerer, ufrag);
    }

    /// The client end of a new session of the server's, and its ufrag.
    fn offer(client: SocketAddr, server: &mut Side, server_id: u32) -> (Connection, String) {
        let now = Instant::now();
        let (session, description) = Session::new(client, true, now).unwrap();
        let client_ufrag = description.ice.ufrag.clone();
        let (mut offerer, offers) =
            Connection::connect(session, description, 7, "net".to_string(), IceMode::Full);

        let local = server.pool.local_addr().unwrap();
        let (session, description) = Session::new(local, false, now).unwrap();
        let server_ufrag = description.ice.ufrag.clone();
        let (remote, candidates) = Connection::parse_offer(&offers[0]).unwrap();
        let (answerer, answers) = Connection::accept(
            session,
            description,
            &offers[0],
            remote,
            candidates,
            IceMode::Full,
            now,
        )
        .unwrap();
        offerer
            .handle(ConnectionInput::Signal(answers[0].clone(), now))
            .unwrap();
        server.pool.add(server_id, answerer, server_ufrag);
        (offerer, client_ufrag)
    }

    fn all_acknowledged(side: &mut Side) -> bool {
        let mut entries = side.pool.entries.values_mut();
        entries.all(|entry| entry.connection.get().buffered_amount() == 0)
    }

    #[track_caller]
    fn drive_until(
        clients: &mut [Side],
        server: &mut Side,
        mut done: impl FnMut(&mut [Side], &mut Side) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(clients, server) {
            assert!(Instant::now() < deadline, "did not happen in time");
            clients.iter_mut().for_each(Side::drive);
            server.drive();
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// A server with sessions 0 to `N - 1`, each with a client of its own that calls it 0.
    fn connected<const N: usize>() -> ([Side; N], Side) {
        let (mut clients, mut server) = ([(); N].map(|()| Side::new()), Side::new());
        for (id, client) in clients.iter_mut().enumerate() {
            dial(client, 0, &mut server, id as u32);
        }
        drive_until(&mut clients, &mut server, |clients, server| {
            server.ready.len() == N
                && all_acknowledged(server)
                && clients
                    .iter_mut()
                    .all(|client| client.ready == [0] && all_acknowledged(client))
        });
        (clients, server)
    }

    fn is_empty(side: &Side) -> bool {
        side.pool.entries.is_empty()
            && side.pool.keys.is_empty()
            && side.pool.router.by_addr.is_empty()
            && side.pool.router.sharing.is_empty()
            && side.pool.router.provisional.is_empty()
            && side.pool.router.by_ufrag.is_empty()
    }

    #[test]
    fn many_sessions_closed_at_once_all_deliver_and_say_goodbye() {
        let (mut clients, mut server) = connected::<60>();
        for id in 0..60 {
            server.send(id, &id.to_be_bytes());
            server.pool.close(&id);
        }
        assert!(server.pool.is_closing());

        drive_until(&mut clients, &mut server, |clients, server| {
            is_empty(server) && clients.iter().all(|client| client.failed == [0])
        });
        for (id, client) in clients.iter().enumerate() {
            let last_words = (id as u32).to_be_bytes().to_vec();
            assert_eq!(client.messages, [(0, last_words)]);
            assert!(is_empty(client));
        }
        assert!(server.failed.is_empty());
    }

    #[test]
    fn a_closed_session_gives_up_on_a_peer_that_never_acknowledges() {
        let (mut clients, mut server) = connected::<1>();
        server.send(0, b"last words");
        server.pool.close(&0);
        assert_eq!(server.pool.next_timeout(), Some(Duration::ZERO));
        server.drive();
        assert!(server.pool.is_closing());

        let entry = server.pool.entries.values_mut().next().unwrap();
        assert!(entry.close_by.unwrap() > Instant::now() + CLOSE_LINGER / 2);
        entry.wait = Instant::now() + 2 * CLOSE_LINGER;
        assert!(server.pool.next_timeout().unwrap() <= CLOSE_LINGER);

        let entry = server.pool.entries.values_mut().next().unwrap();
        entry.close_by = Some(Instant::now());
        server.drive();
        assert!(is_empty(&server));
        drive_until(&mut clients, &mut server, |clients, _| {
            clients[0].failed == [0]
        });
        assert_eq!(clients[0].messages, [(0, b"last words".to_vec())]);
    }

    #[test]
    fn a_session_that_fails_while_closing_is_gone_without_an_event() {
        let ([mut client], mut server) = connected();
        server.send(0, b"last words");
        server.pool.close(&0);
        client.pool.close(&0);
        assert!(is_empty(&client));
        std::thread::sleep(Duration::from_millis(20));
        server.drive();
        assert!(is_empty(&server) && server.failed.is_empty());
    }

    #[test]
    fn send_rejects_unknown_and_not_yet_ready_sessions() {
        let (mut client, mut server) = (Side::new(), Side::new());
        assert!(
            server
                .pool
                .send(0, Channel::Reliable, (&b"message"[..]).into())
                .is_err()
        );
        dial(&mut client, 0, &mut server, 0);
        assert!(
            server
                .pool
                .send(0, Channel::Reliable, (&b"message"[..]).into())
                .is_err()
        );
        assert!(
            server
                .pool
                .send(0, Channel::Unreliable, (&b"message"[..]).into())
                .is_err()
        );
    }

    #[test]
    fn a_session_closed_before_it_is_ready_is_gone_at_once() {
        let (mut client, mut server) = (Side::new(), Side::new());
        dial(&mut client, 0, &mut server, 0);
        for _ in 0..3 {
            client.drive();
            server.drive();
        }
        server.pool.close(&0);
        server.pool.close(&0);
        assert!(is_empty(&server));
    }

    #[test]
    fn nothing_is_received_from_a_closed_session() {
        let (mut clients, mut server) = connected::<1>();
        server.send(0, b"last words");
        server.pool.close(&0);
        clients[0].send(0, b"too late");
        drive_until(&mut clients, &mut server, |_, server| is_empty(server));
        assert!(server.messages.is_empty());
    }

    #[test]
    fn a_session_opens_under_the_id_of_one_that_is_still_closing() {
        let ([old], mut server) = connected();
        let mut clients = [old, Side::new()];
        server.send(0, &[1; 300_000]);
        server.pool.close(&0);
        dial(&mut clients[1], 0, &mut server, 0);
        server.drive();
        assert!(server.pool.is_closing());

        drive_until(&mut clients, &mut server, |clients, server| {
            server.ready == [0, 0] && clients[0].failed == [0]
        });
        server.send(0, b"new");
        clients[1].send(0, b"hello");
        drive_until(&mut clients, &mut server, |clients, server| {
            !clients[1].messages.is_empty() && !server.messages.is_empty()
        });
        assert_eq!(clients[0].messages, [(0, vec![1; 300_000])]);
        assert_eq!(clients[1].messages, [(0, b"new".to_vec())]);
        assert_eq!(server.messages, [(0, b"hello".to_vec())]);
        assert!(server.failed.is_empty() && !server.pool.is_closing());
    }

    #[test]
    fn a_closing_session_does_not_keep_its_address_from_a_new_one() {
        let (mut clients, mut server) = connected::<1>();
        server.send(0, b"never acknowledged");
        server.pool.close(&0);
        clients[0].forget_everything();
        dial(&mut clients[0], 1, &mut server, 1);

        drive_until(&mut clients, &mut server, |_, server| {
            server.ready == [0, 1]
        });
        assert!(server.pool.is_closing());
        clients[0].send(1, b"hello");
        drive_until(&mut clients, &mut server, |_, server| {
            server.messages == [(1, b"hello".to_vec())]
        });
    }

    /// The new session has both the id and the address of the one that is still closing.
    #[test]
    fn a_session_opens_while_its_predecessor_is_still_delivering() {
        let (mut clients, mut server) = connected::<1>();
        server.send(0, &[1; 300_000]);
        server.pool.close(&0);
        dial(&mut clients[0], 1, &mut server, 0);
        assert!(server.pool.is_closing());

        drive_until(&mut clients, &mut server, |clients, server| {
            server.ready == [0, 0] && clients[0].ready == [0, 1]
        });
        server.send(0, b"new");
        drive_until(&mut clients, &mut server, |clients, server| {
            clients[0].messages.len() == 2 && clients[0].failed == [0] && !server.pool.is_closing()
        });
        let messages = [(0, vec![1; 300_000]), (1, b"new".to_vec())];
        clients[0].messages.sort();
        assert_eq!(clients[0].messages, messages);
        assert!(server.failed.is_empty());
    }

    #[test]
    fn a_client_that_starts_over_on_its_socket_joins_before_its_old_session_ends() {
        let (mut clients, mut server) = connected::<1>();
        clients[0].forget_everything();
        dial(&mut clients[0], 1, &mut server, 1);
        drive_until(&mut clients, &mut server, |clients, server| {
            server.ready == [0, 1] && clients[0].ready == [0, 1]
        });
        assert!(server.failed.is_empty());
        clients[0].send(1, b"hello");
        drive_until(&mut clients, &mut server, |_, server| {
            server.messages == [(1, b"hello".to_vec())]
        });
    }

    #[test]
    fn dropping_a_pool_tells_the_peers() {
        let (mut clients, mut server) = connected::<2>();
        server.send(0, b"last words");
        server.pool.close(&0);
        drop(server);

        drive_until(&mut clients, &mut Side::new(), |clients, _| {
            clients.iter().all(|client| client.failed == [0])
        });
        assert_eq!(clients[0].messages, [(0, b"last words".to_vec())]);
    }

    fn socket() -> UdpSocket {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    /// A client that checks every address pair from both of its interfaces, answers a check from
    /// where it came in, and sends everything else from the second one.
    #[test]
    fn a_client_that_sends_from_another_address_than_the_selected_one_joins() {
        let interfaces = [socket(), socket()];
        let mut server = Side::new();
        let server_addr = server.pool.local_addr().unwrap();
        let (mut client, _) = offer(interfaces[0].local_addr().unwrap(), &mut server, 0);

        let mut buf = [0; 2048];
        let mut ready = false;
        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while received.is_empty() || server.messages.is_empty() {
            assert!(
                Instant::now() < deadline,
                "ready: client {ready}, server {:?}",
                server.ready
            );
            let mut inbound = vec![(1, None)];
            for (interface, socket) in interfaces.iter().enumerate() {
                while let Ok((len, _)) = socket.recv_from(&mut buf) {
                    inbound.push((interface, Some(buf[..len].to_vec())));
                }
            }
            for (interface, packet) in inbound {
                let now = Instant::now();
                let _ = client.handle(match packet {
                    Some(data) => ConnectionInput::Packet(data.into(), server_addr, now),
                    None => ConnectionInput::Timeout(now),
                });
                while let Some(output) = client.poll() {
                    match output {
                        SessionOutput::Send(data, to) => {
                            let from = match &data[..] {
                                data if data.starts_with(&BINDING_REQUEST) => &interfaces[..],
                                data if stun::is_stun(data) => &interfaces[interface..=interface],
                                _ => &interfaces[1..],
                            };
                            for socket in from {
                                socket.send_to(&data, to).unwrap();
                            }
                        }
                        SessionOutput::Event(SessionEvent::Ready) => {
                            ready = true;
                            let hello = ConnectionInput::Send(
                                Channel::Reliable,
                                b"hello".to_vec().into(),
                                now,
                            );
                            client.handle(hello).unwrap();
                        }
                        SessionOutput::Message(_, data) => received.push(data),
                        _ => {}
                    }
                }
            }
            let was_ready = !server.ready.is_empty();
            server.drive();
            if !was_ready && !server.ready.is_empty() {
                server.send(0, b"welcome");
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        assert_eq!(server.messages, [(0, b"hello".to_vec())]);
        assert_eq!(received, [b"welcome".to_vec()]);
        let selected = server.pool.entries.values().next().unwrap().remote_addr;
        assert_eq!(selected, Some(interfaces[0].local_addr().unwrap()));
    }

    #[test]
    fn a_check_without_the_credentials_of_a_session_verifies_no_address() {
        let mut server = Side::new();
        let server_addr = server.pool.local_addr().unwrap();
        let (home, stranger) = (socket(), socket());
        let (mut client, _) = offer(home.local_addr().unwrap(), &mut server, 0);
        let mut now = Instant::now();
        let check = loop {
            match client.poll() {
                Some(SessionOutput::Send(data, _)) if data.starts_with(&BINDING_REQUEST) => {
                    break data;
                }
                Some(_) => {}
                None => {
                    now += Duration::from_millis(50);
                    client.handle(ConnectionInput::Timeout(now)).unwrap();
                }
            }
        };

        // The ufrag in them leads to the session, but its ICE agent has to vouch for the sender.
        let mut forged = check.clone();
        let last = forged.len() - 1;
        forged[last - 20] ^= 1;
        let mut indication = check.clone();
        indication[1] = 0x11;
        for datagram in [&forged, &indication] {
            stranger.send_to(datagram, server_addr).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
        server.drive();
        assert!(server.pool.router.sharing.is_empty());

        home.send_to(&check, server_addr).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        server.drive();
        let shared: Vec<_> = server.pool.router.sharing.keys().copied().collect();
        assert_eq!(shared, [home.local_addr().unwrap()]);
    }
}
