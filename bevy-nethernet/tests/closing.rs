//! What a session still delivers after `disconnect`, and when the other side hears that it is over.
use bevy_nethernet::prelude::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime};

/// Less than the five seconds after which ICE used to notice a peer that is gone.
const SOON: Duration = Duration::from_secs(3);
const LAST_WORDS: &[u8] = &[7; 100_000];

fn spin(within: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn lan_pair() -> (NetherServer, NetherClient) {
    let mut server = NetherServer::new(1234, loopback(), |_| {}).unwrap();
    server.set_server_data(ServerData::new("Test Server".into(), "World".into()));
    let addr = server.local_addr().unwrap();
    let mut client = NetherClient::new(5678, |config| {
        config.broadcast_address = Some(addr);
        config.broadcast_interval = Duration::from_millis(50);
    })
    .unwrap();
    assert!(spin(Duration::from_secs(5), || {
        server.update();
        client.update();
        client.discovered().contains_key(&1234)
    }));
    (server, client)
}

fn dial_lan(_: &NetherServer, client: &mut NetherClient) {
    client.connect(1234).unwrap();
}

fn http_pair() -> (NetherHttpServer, NetherHttpClient) {
    let mut server =
        NetherHttpServer::bind(loopback(), |config| config.token_trust = None).unwrap();
    server.set_identity(ServerIdentity::generate("server", SystemTime::now()).unwrap());
    (server, NetherHttpClient::new())
}

fn dial_http(server: &NetherHttpServer, client: &mut NetherHttpClient) {
    let url = format!("http://{}", server.local_addr().unwrap());
    client.connect("5678".to_string(), url).unwrap();
}

macro_rules! closing_tests {
    ($name:ident, $pair:path, $dial:path, $server_event:ident, $client_event:ident) => {
        mod $name {
            use super::*;

            #[test]
            fn last_words_arrive_and_the_client_is_told_soon() {
                let (mut server, mut client) = $pair();
                $dial(&server, &mut client);
                let mut id = None;
                assert!(spin(Duration::from_secs(10), || {
                    server.update();
                    client.update();
                    id = server.sessions().next().cloned();
                    client.is_connected() && id.is_some()
                }));
                let id = id.unwrap();
                while server.next_event().is_some() || client.next_event().is_some() {}

                server.send(&id, LAST_WORDS).unwrap();
                server.disconnect(&id);
                server.disconnect(&id);
                assert_eq!(server.sessions().count(), 0);
                assert!(server.send(&id, b"too late").is_err());
                assert!(matches!(
                    server.next_event(),
                    Some($server_event::SessionDisconnected(gone)) if gone == id
                ));

                client.send(b"too late").unwrap();
                assert!(spin(SOON, || {
                    server.update();
                    client.update();
                    matches!(client.next_event(), Some($client_event::Disconnected))
                }));
                assert_eq!(client.recv().as_deref(), Some(LAST_WORDS));
                assert!(!client.is_connected() && client.remote_addr().is_none());
                client.disconnect();
                assert!(client.next_event().is_none());
                assert!(!server.is_closing());
                assert!(server.recv().is_none() && server.next_event().is_none());
            }

            #[test]
            fn unacknowledged_bytes_are_counted_down_to_nothing() {
                let (mut server, mut client) = $pair();
                assert_eq!(client.buffered_amount(), 0);
                $dial(&server, &mut client);
                assert!(spin(Duration::from_secs(10), || {
                    server.update();
                    client.update();
                    client.is_connected() && server.sessions().next().is_some()
                }));
                let id = server.sessions().next().unwrap().clone();

                server.send(&id, LAST_WORDS).unwrap();
                client.send(LAST_WORDS).unwrap();
                assert!(server.buffered_amount(&id).unwrap() >= LAST_WORDS.len());
                assert!(client.buffered_amount() >= LAST_WORDS.len());
                assert!(spin(SOON, || {
                    server.update();
                    client.update();
                    server.buffered_amount(&id) == Some(0) && client.buffered_amount() == 0
                }));
                assert!(server.recv().is_some() && client.recv().is_some());

                server.send(&id, LAST_WORDS).unwrap();
                server.disconnect(&id);
                assert_eq!(server.buffered_amount(&id), None);
                client.disconnect();
                assert_eq!(client.buffered_amount(), 0);
            }

            #[test]
            fn a_client_is_told_when_its_server_exits_right_after_disconnect() {
                let (mut server, mut client) = $pair();
                $dial(&server, &mut client);
                assert!(spin(Duration::from_secs(10), || {
                    server.update();
                    client.update();
                    client.is_connected() && server.sessions().next().is_some()
                }));
                while client.next_event().is_some() {}
                let id = server.sessions().next().unwrap().clone();
                server.disconnect(&id);
                drop(server);

                assert!(spin(SOON, || {
                    client.update();
                    matches!(client.next_event(), Some($client_event::Disconnected))
                }));
            }

            #[test]
            fn a_client_that_disconnects_can_connect_again_at_once() {
                let (mut server, mut client) = $pair();
                $dial(&server, &mut client);
                assert!(spin(Duration::from_secs(10), || {
                    server.update();
                    client.update();
                    client.is_connected() && server.sessions().next().is_some()
                }));
                let old = server.sessions().next().unwrap().clone();

                client.send(LAST_WORDS).unwrap();
                client.disconnect();
                assert!(client.is_closing() && !client.is_connected());
                assert!(client.send(b"too late").is_err());
                $dial(&server, &mut client);
                assert!(spin(SOON, || {
                    server.update();
                    client.update();
                    client.is_connected() && server.sessions().any(|id| *id != old)
                }));
                assert!(spin(SOON, || {
                    server.update();
                    client.update();
                    !client.is_closing() && server.sessions().all(|id| *id != old)
                }));

                client.send(b"again").unwrap();
                let mut received = Vec::new();
                assert!(spin(SOON, || {
                    server.update();
                    client.update();
                    received.extend(server.recv().map(|(_, data)| data));
                    received.len() == 2
                }));
                assert!(*received[0] == *LAST_WORDS && *received[1] == *b"again");
            }
        }
    };
}

closing_tests!(
    lan,
    lan_pair,
    dial_lan,
    NetherServerEvent,
    NetherClientEvent
);
closing_tests!(
    http,
    http_pair,
    dial_http,
    NetherHttpServerEvent,
    NetherHttpClientEvent
);
