//! One UDP socket serving every session of a server, each datagram routed to the session it belongs to.
use super::advertised_media;
use nethernet::util::stun;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const ROUTE_CHANNEL_CAPACITY: usize = 1024;

/// Addresses one session may receive from besides the one it sends to; enough for a peer with a
/// few interfaces, each with an IPv4 and an IPv6 address.
const MAX_CHECKED_ADDRS: usize = 8;

/// Sessions that may share one address, as each of them has to look at every packet from there.
const MAX_SESSIONS_PER_ADDR: usize = 4;

type Datagram = (Box<[u8]>, SocketAddr);

pub(crate) struct SharedSocket {
    socket: Arc<UdpSocket>,
    advertised: SocketAddr,
    advertised_ips: Vec<IpAddr>,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    sessions: HashMap<u64, mpsc::Sender<Datagram>>,
    router: Router,
}

impl SharedSocket {
    pub(crate) async fn bind(addr: SocketAddr, advertised_ip: Option<IpAddr>) -> io::Result<Self> {
        let socket = Arc::new(UdpSocket::bind(addr).await?);
        let (advertised, advertised_ips) = advertised_media(socket.local_addr()?, advertised_ip);
        tracing::debug!(
            "NetherNet shared media socket on port {}, advertising {:?}",
            advertised.port(),
            advertised_ips
        );
        let state = Arc::new(Mutex::new(State::default()));
        let task = tokio::spawn(Self::dispatch(socket.clone(), state.clone()));
        Ok(Self {
            socket,
            advertised,
            advertised_ips,
            state,
            task,
        })
    }

    /// The address answers name as the local candidate.
    pub(crate) fn advertised_addr(&self) -> SocketAddr {
        self.advertised
    }

    /// Every address answers name as a local candidate on the advertised port.
    pub(crate) fn advertised_ips(&self) -> &[IpAddr] {
        &self.advertised_ips
    }

    /// Registers a session reached through the STUN username fragment `local_ufrag`; the route keeps the socket open.
    pub(crate) fn route(self: &Arc<Self>, local_ufrag: String) -> SharedRoute {
        let (tx, rx) = mpsc::channel(ROUTE_CHANNEL_CAPACITY);
        let mut state = lock(&self.state);
        let id = state.next_id;
        state.next_id += 1;
        state.sessions.insert(id, tx);
        state.router.register_ufrag(local_ufrag.clone(), id);
        SharedRoute {
            id,
            local_ufrag,
            remote_addr: None,
            checked: Vec::new(),
            shared: self.clone(),
            packets: rx,
        }
    }

    async fn dispatch(socket: Arc<UdpSocket>, state: Arc<Mutex<State>>) {
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(received) => received,
                Err(e) => {
                    tracing::debug!("recv error: {e}");
                    continue;
                }
            };
            let state = lock(&state);
            for id in state.router.route(from, &buf[..n]) {
                if let Some(tx) = state.sessions.get(&id) {
                    let _ = tx.try_send((buf[..n].into(), from));
                }
            }
        }
    }
}

impl Drop for SharedSocket {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One session's view of a shared socket; deregisters it when dropped.
pub(crate) struct SharedRoute {
    id: u64,
    local_ufrag: String,
    remote_addr: Option<SocketAddr>,
    checked: Vec<SocketAddr>,
    shared: Arc<SharedSocket>,
    packets: mpsc::Receiver<Datagram>,
}

impl SharedRoute {
    pub(crate) async fn recv_from(&mut self) -> Option<Datagram> {
        self.packets.recv().await
    }

    pub(crate) async fn send_to(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        if self.remote_addr.is_none() {
            lock(&self.shared.state).router.note_sent(to, self.id);
        }
        self.shared.socket.send_to(data, to).await
    }

    /// Routes everything from `addr` to this session once its pair is selected; retried while another session holds `addr`.
    pub(crate) fn claim(&mut self, addr: SocketAddr) {
        if self.remote_addr.is_none() && lock(&self.shared.state).router.claim_addr(addr, self.id) {
            self.remote_addr = Some(addr);
        }
    }

    /// Also routes everything from `addr` to this session, whose agent has accepted a connectivity
    /// check from there. A peer with several interfaces checks each of them and may send from
    /// another one than the pair selected here, and one that starts over on its socket needs the
    /// address before its former session has ended.
    pub(crate) fn add_checked(&mut self, addr: SocketAddr) {
        let addr = canonical(addr);
        if self.checked.len() < MAX_CHECKED_ADDRS
            && !self.checked.contains(&addr)
            && lock(&self.shared.state).router.add_checked(addr, self.id)
        {
            self.checked.push(addr);
        }
    }
}

impl Drop for SharedRoute {
    fn drop(&mut self) {
        let mut state = lock(&self.shared.state);
        state.sessions.remove(&self.id);
        state
            .router
            .release(self.id, &self.local_ufrag, self.remote_addr);
    }
}

/// A dual-stack socket reports IPv4 peers as `::ffff:a.b.c.d`; keys use the plain form either way.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Router {
    by_addr: HashMap<SocketAddr, u64>,
    /// Shared with the owner in `by_addr`: a check shows who sent it, not that the address is
    /// theirs. DTLS discards what is meant for another session.
    checked: HashMap<SocketAddr, HashSet<u64>>,
    provisional: HashMap<SocketAddr, HashSet<u64>>,
    by_ufrag: HashMap<String, u64>,
}

impl Router {
    fn route(&self, from: SocketAddr, datagram: &[u8]) -> Vec<u64> {
        let from = canonical(from);
        let is_stun = stun::is_stun(datagram);
        if is_stun
            && let Some(ufrag) = stun::local_ufrag(datagram)
            && let Some(id) = self.by_ufrag.get(&ufrag)
        {
            return vec![*id];
        }
        let mut ids = Vec::new();
        if let Some(id) = self.by_addr.get(&from) {
            ids.push(*id);
        } else if is_stun {
            ids.extend(self.provisional.get(&from).into_iter().flatten());
        }
        for id in self.checked.get(&from).into_iter().flatten() {
            if !ids.contains(id) {
                ids.push(*id);
            }
        }
        ids
    }

    fn register_ufrag(&mut self, ufrag: String, id: u64) {
        self.by_ufrag.insert(ufrag, id);
    }

    /// Whether `id` owns `addr` afterwards; the first session to claim an address keeps it.
    fn claim_addr(&mut self, addr: SocketAddr, id: u64) -> bool {
        *self.by_addr.entry(canonical(addr)).or_insert(id) == id
    }

    /// Whether `addr` leads to `id` afterwards; only so many sessions can share one.
    fn add_checked(&mut self, addr: SocketAddr, id: u64) -> bool {
        let ids = self.checked.entry(canonical(addr)).or_default();
        if ids.len() < MAX_SESSIONS_PER_ADDR {
            ids.insert(id);
        }
        ids.contains(&id)
    }

    fn note_sent(&mut self, addr: SocketAddr, id: u64) {
        self.provisional
            .entry(canonical(addr))
            .or_default()
            .insert(id);
    }

    fn release(&mut self, id: u64, ufrag: &str, addr: Option<SocketAddr>) {
        if self.by_ufrag.get(ufrag) == Some(&id) {
            self.by_ufrag.remove(ufrag);
        }
        if let Some(addr) = addr.map(canonical)
            && self.by_addr.get(&addr) == Some(&id)
        {
            self.by_addr.remove(&addr);
        }
        for by_addr in [&mut self.checked, &mut self.provisional] {
            by_addr.retain(|_, ids| {
                ids.remove(&id);
                !ids.is_empty()
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addr::Addr;
    use crate::session::{Session, SessionSocket};
    use nethernet::connection::{Connection, ConnectionInput, IceMode};
    use nethernet::sans::Sans;
    use nethernet::session::{Session as SansSession, SessionOutput};
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn stun(typ: u16, username: Option<&str>) -> Vec<u8> {
        let mut attributes = Vec::new();
        if let Some(username) = username {
            attributes.extend_from_slice(&0x0006u16.to_be_bytes());
            attributes.extend_from_slice(&(username.len() as u16).to_be_bytes());
            attributes.extend_from_slice(username.as_bytes());
            attributes.resize(attributes.len().next_multiple_of(4), 0);
        }
        let mut message = Vec::new();
        message.extend_from_slice(&typ.to_be_bytes());
        message.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
        message.extend_from_slice(&0x2112_a442u32.to_be_bytes());
        message.extend_from_slice(&[7; 12]);
        message.extend_from_slice(&attributes);
        message
    }

    fn binding_request(username: &str) -> Vec<u8> {
        stun(0x0001, Some(username))
    }

    #[test]
    fn a_binding_request_reaches_the_session_owning_its_ufrag() {
        let mut router = Router::default();
        router.register_ufrag("first".into(), 1);
        router.register_ufrag("second".into(), 2);

        assert_eq!(
            router.route(addr(1), &binding_request("second:peer")),
            vec![2]
        );
        assert_eq!(
            router.route(addr(1), &binding_request("unknown:peer")),
            Vec::<u64>::new()
        );
    }

    #[test]
    fn a_claimed_address_routes_every_datagram() {
        let mut router = Router::default();
        router.claim_addr(addr(1), 7);

        assert_eq!(router.route(addr(1), b"dtls"), vec![7]);
        assert_eq!(router.route(addr(2), b"dtls"), Vec::<u64>::new());
    }

    #[test]
    fn a_reply_without_a_username_reaches_the_sessions_that_sent_to_its_address() {
        let mut router = Router::default();
        router.note_sent(addr(1), 3);

        assert_eq!(router.route(addr(1), &stun(0x0101, None)), vec![3]);
        assert_eq!(router.route(addr(1), b"dtls"), Vec::<u64>::new());
    }

    #[test]
    fn a_mapped_reply_reaches_the_session_that_sent_to_the_plain_address() {
        let mut router = Router::default();
        router.note_sent(addr(1), 5);
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 1));

        assert_eq!(router.route(mapped, &stun(0x0101, None)), vec![5]);
    }

    #[test]
    fn a_claimed_address_matches_its_mapped_form() {
        let mut router = Router::default();
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 1));
        assert!(router.claim_addr(mapped, 6));

        assert_eq!(router.route(addr(1), b"dtls"), vec![6]);
        router.release(6, "", Some(addr(1)));
        assert!(router.route(mapped, b"dtls").is_empty());
    }

    #[test]
    fn an_address_owned_by_another_session_is_not_claimed_until_released() {
        let mut router = Router::default();
        assert!(router.claim_addr(addr(1), 1));
        assert!(!router.claim_addr(addr(1), 2));
        assert_eq!(router.route(addr(1), b"dtls"), vec![1]);

        router.release(1, "", Some(addr(1)));
        assert!(router.claim_addr(addr(1), 2));
        assert_eq!(router.route(addr(1), b"dtls"), vec![2]);
    }

    #[test]
    fn a_checked_address_is_shared_with_the_session_that_claimed_it() {
        let mut router = Router::default();
        router.register_ufrag("late".into(), 2);
        assert!(router.claim_addr(addr(1), 1));
        assert_eq!(
            router.route(addr(1), &binding_request("late:peer")),
            vec![2]
        );
        assert_eq!(router.route(addr(1), b"dtls"), vec![1]);

        assert!(router.add_checked(addr(1), 1));
        assert!(router.add_checked(addr(1), 2));
        assert_eq!(router.route(addr(1), b"dtls"), vec![1, 2]);
        assert_eq!(router.route(addr(1), &stun(0x0101, None)), vec![1, 2]);

        router.release(1, "", Some(addr(1)));
        assert_eq!(router.route(addr(1), b"dtls"), vec![2]);
        router.release(2, "late", None);
        assert!(router.checked.is_empty());
    }

    #[test]
    fn a_limited_number_of_sessions_share_an_address() {
        let mut router = Router::default();
        let sharing: Vec<u64> = (0..100)
            .filter(|id| router.add_checked(addr(1), *id))
            .collect();
        assert_eq!(sharing, [0, 1, 2, 3]);
        assert_eq!(router.route(addr(1), b"dtls").len(), MAX_SESSIONS_PER_ADDR);
    }

    #[test]
    fn a_released_session_receives_nothing() {
        let mut router = Router::default();
        router.register_ufrag("ufrag".into(), 4);
        router.claim_addr(addr(1), 4);
        router.add_checked(addr(3), 4);
        router.note_sent(addr(2), 4);

        router.release(4, "ufrag", Some(addr(1)));

        assert!(
            router
                .route(addr(1), &binding_request("ufrag:peer"))
                .is_empty()
        );
        assert!(router.route(addr(2), &binding_request("x:y")).is_empty());
        assert!(router.route(addr(3), b"dtls").is_empty());
    }

    #[tokio::test]
    async fn an_advertised_ip_is_the_only_address_answers_name() {
        let public: IpAddr = "203.0.113.7".parse().unwrap();
        let shared = SharedSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), Some(public))
            .await
            .unwrap();
        let port = shared.socket.local_addr().unwrap().port();

        assert_eq!(shared.advertised_addr(), SocketAddr::new(public, port));
        assert_eq!(shared.advertised_ips(), [public]);
    }

    #[tokio::test]
    async fn a_specific_bind_address_is_answered_as_bound() {
        let shared = SharedSocket::bind(addr(0), None).await.unwrap();
        let bound = shared.socket.local_addr().unwrap();

        assert_eq!(shared.advertised_addr(), bound);
        assert_eq!(shared.advertised_ips(), [bound.ip()]);
    }

    #[tokio::test]
    async fn only_an_accepted_binding_request_makes_an_address_a_checked_one() {
        let now = Instant::now();
        let shared = Arc::new(SharedSocket::bind(addr(0), None).await.unwrap());
        let (session, description) = SansSession::new(addr(9), true, now).unwrap();
        let (mut client, offer) =
            Connection::connect(session, description, 1, "peer".into(), IceMode::Full);
        let (remote, candidates) = Connection::parse_offer(&offer[0]).unwrap();
        let (session, description) =
            SansSession::new(shared.advertised_addr(), false, now).unwrap();
        let ufrag = description.ice.ufrag.clone();
        let (server, answer) = Connection::accept(
            session,
            description,
            &offer[0],
            remote,
            candidates,
            IceMode::Full,
            now,
        )
        .unwrap();
        client
            .handle(ConnectionInput::Signal(answer[0].clone(), now))
            .unwrap();
        client.handle(ConnectionInput::Timeout(now)).unwrap();
        let check = std::iter::from_fn(|| client.poll())
            .find_map(|output| match output {
                SessionOutput::Send(data, _) => Some(data),
                _ => None,
            })
            .expect("the client checks the server");
        let mut forged = check.clone();
        let priority = [0x00, 0x24, 0x00, 0x04];
        let at = check.windows(4).position(|w| w == priority).unwrap();
        forged[at + 4] ^= 1;
        let mut indication = check.clone();
        indication[1] |= 0x10;
        let _session = Session::spawn(
            SessionSocket::Shared(shared.route(ufrag)),
            server,
            Addr::default(),
            Addr::default(),
        );

        let mut from = Vec::new();
        for datagram in [&forged, &indication, &check] {
            let socket = UdpSocket::bind(addr(0)).await.unwrap();
            socket
                .send_to(datagram, shared.advertised_addr())
                .await
                .unwrap();
            from.push(socket.local_addr().unwrap());
        }

        let checked = || lock(&shared.state).router.checked.clone();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !checked().contains_key(&from[2]) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the check should be accepted");
        assert_eq!(checked().len(), 1, "{from:?} {:?}", checked());
    }

    #[tokio::test]
    async fn a_session_is_given_only_a_few_checked_addresses() {
        let shared = Arc::new(SharedSocket::bind(addr(0), None).await.unwrap());
        let mut route = shared.route("ufrag".into());
        for port in 1..100 {
            route.add_checked(addr(port));
        }
        assert_eq!(lock(&shared.state).router.checked.len(), MAX_CHECKED_ADDRS);
    }
}
