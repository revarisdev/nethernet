# bevy-nethernet

NetherNet client and server plugins for Bevy.

The plugins drive a server or client resource in `PreUpdate` over non-blocking sockets. Sessions
run on the sans-io [`nethernet`](https://github.com/bedrock-crustaceans/nethernet/tree/main/nethernet)
crate, so there is no async runtime and no background thread. Only `bevy_app` and `bevy_ecs` are
required, so headless servers work.

Early days: the API may still change between minor versions.

## Installation

```toml
[dependencies]
bevy-nethernet = "0.1"
```

Enable the `tls` feature for HTTPS signaling.

## LAN server

```rust no_run
use bevy_app::{ScheduleRunnerPlugin, prelude::*};
use bevy_ecs::prelude::*;
use bevy_nethernet::prelude::*;
use std::time::Duration;

#[derive(Component)]
struct Player(NetherSessionId);

fn main() -> std::io::Result<()> {
    let mut server = NetherServer::new(rand::random(), "0.0.0.0:7551".parse().unwrap(), |_| {})?;
    server.set_server_data(ServerData::new("My Server".into(), "My World".into()));

    App::new()
        .add_plugins((ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)), NetherServerPlugin))
        .insert_resource(server)
        .add_systems(Update, (on_connect, echo))
        .run();
    Ok(())
}

fn on_connect(mut events: MessageReader<NetherServerEvent>, mut commands: Commands) {
    for event in events.read() {
        if let NetherServerEvent::SessionConnected(id) = event {
            commands.spawn(Player(id.clone()));
        }
    }
}

fn echo(mut server: ResMut<NetherServer>) {
    while let Some((id, packet)) = server.recv() {
        let _ = server.send(&id, &packet);
    }
}
```

## LAN client

```rust no_run
use bevy_app::{ScheduleRunnerPlugin, prelude::*};
use bevy_ecs::prelude::*;
use bevy_nethernet::prelude::*;
use std::time::Duration;

fn main() -> std::io::Result<()> {
    App::new()
        .add_plugins((ScheduleRunnerPlugin::run_loop(Duration::from_millis(10)), NetherClientPlugin))
        .insert_resource(NetherClient::new(rand::random(), |_| {})?)
        .add_systems(Update, (on_event, print))
        .run();
    Ok(())
}

fn on_event(mut events: MessageReader<NetherClientEvent>, mut client: ResMut<NetherClient>) {
    for event in events.read() {
        match event {
            NetherClientEvent::ServerDiscovered(network_id, _) if !client.is_connected() => {
                let _ = client.connect(*network_id);
            }
            NetherClientEvent::Connected => {
                let _ = client.send(b"hello");
            }
            _ => {}
        }
    }
}

fn print(mut client: ResMut<NetherClient>) {
    while let Some(packet) = client.recv() {
        println!("{} bytes", packet.len());
    }
}
```

## Dedicated servers

`NetherHttpServer` and `NetherHttpClient` signal over HTTP, the way dedicated servers are joined.
They work like the LAN resources, with `NetherHttpServerPlugin` and `NetherHttpClientPlugin`.

```rust no_run
use bevy_nethernet::prelude::*;
use std::time::SystemTime;

fn setup() -> Result<(NetherHttpServer, NetherHttpClient), Box<dyn std::error::Error>> {
    let mut server = NetherHttpServer::bind("0.0.0.0:19132".parse()?, |_| {})?;
    server.set_identity(ServerIdentity::generate("example.com", SystemTime::now())?);

    let mut client = NetherHttpClient::new();
    client.connect("1234".to_string(), "http://127.0.0.1:19132".to_string())?;
    Ok((server, client))
}
```

Vanilla clients only accept answers signed by the server's identity, so joins are answered with
503 until `set_identity` is called. Keep the identity between restarts, as clients pin its key.
With the `tls` feature, `set_tls` serves HTTPS and `NetherHttpClient` can join `https` URLs.

## How it works

- The plugins update their resource in `PreUpdate`, so systems in `Update` see the frame's events
  and messages without any ordering. The `*Set` system sets only matter for systems you add to
  `PreUpdate` yourself.
- Each session has a reliable and an unreliable data channel: `send` and `recv` use the reliable
  one, `send_unreliable` and `recv_unreliable` the other.
- `send` queues what the line can't carry yet, without a limit. `buffered_amount` tells how much the
  peer has not acknowledged, so an app can send less to a slow one.
- `disconnect` still delivers what was sent before, over the next updates, and then tells the peer.
  An app that exits should first update until `is_closing` returns false.
- `NetherServer` answers LAN discovery with the data from `set_server_data`, and
  `NetherClient::discovered` lists the servers that answered.
- All sessions of a server share one UDP socket, which is only read in `update`. What arrives in
  between waits in the socket's receive buffer, and packets that don't fit are lost and have to be
  sent again, so update often. The server asks for a 4 MiB buffer; Linux grants at most
  `net.core.rmem_max`, which is often much lower and worth raising for many players.
- Peers that gathered no candidate reachable from another network get candidates inferred from
  their signaling address. `set_infer_peer_candidates(false)` turns that off.

## License

Apache-2.0
