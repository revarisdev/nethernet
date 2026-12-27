use nethernet::util::endpoint::advertisable;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// Receive buffer asked for on a media socket. Every session of a server shares that one socket, so
/// the buffer has to hold what all of them send between two updates.
const RECV_BUFFER_SIZE: usize = 4 * 1024 * 1024;

pub(crate) fn local_bind_addr() -> SocketAddr {
    let probe = || -> std::io::Result<IpAddr> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.connect((Ipv4Addr::new(8, 8, 8, 8), 80))?;
        socket.local_addr().map(|addr| addr.ip())
    };

    SocketAddr::new(probe().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0)
}

/// Socket for a server's sessions: bound to every interface, with the addresses to announce for it.
pub(crate) struct ServerMedia {
    pub socket: UdpSocket,
    pub local_addr: SocketAddr,
    pub advertised: Vec<IpAddr>,
}

/// The IPv4 addresses a peer may be able to reach this host on, default route first.
pub(crate) fn advertisable_addresses(primary: IpAddr) -> Vec<IpAddr> {
    let mut found = vec![primary];
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    for interface in interfaces {
        let ip = interface.ip();
        if ip.is_ipv4()
            && !interface.is_loopback()
            && advertisable(ip, false)
            && !found.contains(&ip)
        {
            found.push(ip);
        }
    }
    found
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MediaConfig {
    pub media_addr: Option<SocketAddr>,
    pub advertised_ip: Option<IpAddr>,
}

pub(crate) fn bind_media(config: MediaConfig) -> std::io::Result<ServerMedia> {
    let addr = config
        .media_addr
        .unwrap_or(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
    let socket = UdpSocket::bind(addr)?;
    enlarge_recv_buffer(&socket);
    let bound = socket.local_addr()?;
    let (local_addr, advertised) = match config.advertised_ip {
        Some(ip) => (SocketAddr::new(ip, bound.port()), vec![ip]),
        None if bound.ip().is_unspecified() => {
            let primary = local_bind_addr().ip();
            (
                SocketAddr::new(primary, bound.port()),
                advertisable_addresses(primary),
            )
        }
        None => (bound, vec![bound.ip()]),
    };
    Ok(ServerMedia {
        socket,
        local_addr,
        advertised,
    })
}

fn enlarge_recv_buffer(socket: &UdpSocket) {
    let socket = SockRef::from(socket);
    let default = socket.recv_buffer_size().unwrap_or(0);
    let accepted = trial_size(default)
        .filter(|granted| *granted > default)
        .and_then(|_| largest_accepted(default, |size| socket.set_recv_buffer_size(size)));
    tracing::debug!(
        "media socket receive buffer: {default} bytes by default, {accepted:?} accepted, {:?} now",
        socket.recv_buffer_size()
    );
}

/// The buffer another socket ends up with. It can be smaller than `default` where the system's
/// default was raised above what a program may ask for, and could not be set back then.
fn trial_size(default: usize) -> Option<usize> {
    let trial = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    largest_accepted(default, |size| trial.set_recv_buffer_size(size))?;
    trial.recv_buffer_size().ok()
}

/// Offers `RECV_BUFFER_SIZE` to `set`, then ever smaller sizes down to `default`. Linux, Windows
/// and macOS cut a size above the system's limit down to it, but BSD systems refuse it.
fn largest_accepted(
    default: usize,
    mut set: impl FnMut(usize) -> std::io::Result<()>,
) -> Option<usize> {
    std::iter::successors(Some(RECV_BUFFER_SIZE), |size| Some(size / 2))
        .take_while(|size| *size > default)
        .find(|size| set(*size).is_ok())
}

pub(crate) fn bind_discovery_socket(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => bind_dual_stack(addr)?,
        _ => UdpSocket::bind(addr)?,
    };
    socket.set_nonblocking(true)?;
    socket.set_broadcast(true)?;
    Ok(socket)
}

fn bind_dual_stack(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
        return UdpSocket::bind(addr);
    };
    socket.set_only_v6(false)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), addr.port()).into())?;
    Ok(socket.into())
}

pub(crate) fn send_discovery(
    socket: &UdpSocket,
    buf: &[u8],
    addr: SocketAddr,
) -> std::io::Result<usize> {
    let addr = match addr {
        SocketAddr::V4(v4) if socket.local_addr()?.is_ipv6() => {
            SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
        }
        _ => addr,
    };
    socket.send_to(buf, addr)
}

pub(crate) fn recv_discovery(
    socket: &UdpSocket,
    buf: &mut [u8],
    limit: usize,
) -> Vec<(Box<[u8]>, SocketAddr)> {
    let mut received = Vec::new();
    for _ in 0..limit {
        match socket.recv_from(buf) {
            Ok((len, addr)) => received.push((buf[..len].into(), addr)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => tracing::debug!("discovery receive error: {e}"),
        }
    }
    received
}

#[cfg(test)]
mod tests {
    use super::*;
    use nethernet::protocol::constants::MAX_DATAGRAM_SIZE;
    use std::time::{Duration, Instant};

    fn loopback_socket() -> UdpSocket {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    }

    fn recv_within(
        socket: &UdpSocket,
        buf: &mut [u8],
        want: usize,
    ) -> Vec<(Box<[u8]>, SocketAddr)> {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut received = Vec::new();
        while received.len() < want && Instant::now() < deadline {
            received.extend(recv_discovery(socket, buf, 16));
            std::thread::sleep(Duration::from_millis(5));
        }
        received
    }

    #[test]
    fn a_3000_byte_signal_is_received_whole() {
        let receiver = loopback_socket();
        let sender = loopback_socket();
        let mut buf = vec![0u8; MAX_DATAGRAM_SIZE];

        sender
            .send_to(&[9u8; 3000], receiver.local_addr().unwrap())
            .unwrap();

        let received = recv_within(&receiver, &mut buf, 1);
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].0.len(), 3000);
    }

    #[test]
    fn a_receive_error_does_not_end_the_tick() {
        let receiver = loopback_socket();
        let sender = loopback_socket();
        let mut buf = vec![0u8; MAX_DATAGRAM_SIZE];

        sender
            .send_to(&[1u8; 3000], receiver.local_addr().unwrap())
            .unwrap();
        sender
            .send_to(&[2u8; 16], receiver.local_addr().unwrap())
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));

        let received = recv_discovery(&receiver, &mut buf[..1024], 16);
        assert!(
            received.iter().any(|(data, _)| data.as_ref() == [2u8; 16]),
            "the datagram after a failed receive was left for the next tick"
        );
    }
}

#[cfg(test)]
mod advertise_tests {
    use super::*;

    #[test]
    fn the_default_route_address_leads_and_nothing_repeats() {
        let primary: IpAddr = "192.0.2.10".parse().unwrap();
        let found = advertisable_addresses(primary);
        assert_eq!(found[0], primary);
        let mut sorted = found.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), found.len());
        assert!(found.iter().all(|ip| ip.is_ipv4() && !ip.is_loopback()));
    }

    #[test]
    fn server_media_binds_every_interface_on_the_announced_port() {
        let media = bind_media(MediaConfig::default()).unwrap();
        assert!(media.socket.local_addr().unwrap().ip().is_unspecified());
        assert_eq!(
            media.socket.local_addr().unwrap().port(),
            media.local_addr.port()
        );
        assert_eq!(media.advertised[0], media.local_addr.ip());
    }

    #[test]
    fn server_media_binds_the_configured_address_and_announces_it() {
        let media = bind_media(MediaConfig {
            media_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            advertised_ip: None,
        })
        .unwrap();
        let bound = media.socket.local_addr().unwrap();
        assert_eq!(bound.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(media.local_addr, bound);
        assert_eq!(media.advertised, vec![bound.ip()]);
    }

    #[test]
    fn an_advertised_ip_replaces_the_interface_addresses() {
        let public: IpAddr = "203.0.113.7".parse().unwrap();
        let media = bind_media(MediaConfig {
            media_addr: None,
            advertised_ip: Some(public),
        })
        .unwrap();
        let bound = media.socket.local_addr().unwrap();
        assert!(bound.ip().is_unspecified());
        assert_eq!(media.local_addr, SocketAddr::new(public, bound.port()));
        assert_eq!(media.advertised, vec![public]);
    }

    #[test]
    fn server_media_gets_more_receive_buffer_than_a_plain_socket() {
        let size = |socket: &UdpSocket| SockRef::from(socket).recv_buffer_size().unwrap();
        let plain = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let media = bind_media(MediaConfig::default()).unwrap();
        let default = size(&plain);
        let expected = trial_size(default).unwrap_or(0).max(default);
        assert_eq!(size(&media.socket), expected);
    }

    #[test]
    fn a_receive_buffer_the_system_refuses_is_asked_for_again_smaller() {
        let limited_to = |limit| {
            move |size| match size <= limit {
                true => Ok(()),
                false => Err(std::io::Error::other("no buffer space available")),
            }
        };
        assert_eq!(
            largest_accepted(42_080, limited_to(2_000_000)),
            Some(RECV_BUFFER_SIZE / 4)
        );
        assert_eq!(largest_accepted(42_080, limited_to(42_080)), None);
        assert_eq!(largest_accepted(RECV_BUFFER_SIZE, limited_to(0)), None);
    }
}
