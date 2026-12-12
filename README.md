# SAP-RS

A pure Rust implementation of the Session Announcement Protocol (SAP, [RFC 2974](https://www.rfc-editor.org/rfc/rfc2974)),
built for AES67 stream discovery.

It lets an application announce its media sessions on the local network and discover the
sessions announced by others. It runs in background tasks on a [tokio](https://tokio.rs)
runtime.

## Features

- **Announcing**: sessions are announced periodically, with random jitter so that senders
  do not announce in lockstep. A deletion is sent when a session is deleted or replaced,
  and on shutdown.
- **Discovery**: received announcements are reported as events only when something changes:
  a session is found, modified by its sender, deleted, or times out.
- **Wire format**: IPv4 and IPv6 originating sources, authentication data (passed through,
  not verified), optional payload type, and deletions that carry only the `o=` line.

## Usage

```toml
[dependencies]
sap-rs = "1"
```

```rust
use miette::IntoDiagnostic;
use sap_rs::{Event, Sap, SapConfig};
use sdp::SessionDescription;
use std::io::Cursor;

const SDP: &str = "v=0
o=- 123456 1 IN IP4 192.168.1.10
s=My stream
t=0 0
m=audio 5004 RTP/AVP 98
c=IN IP4 239.69.1.1/32
a=rtpmap:98 L24/48000/2
";

#[tokio::main(flavor = "current_thread")]
async fn main() -> miette::Result<()> {
    let (sap, mut events) = Sap::new("eth0", SapConfig::default()).await?;

    // announced every 5 s (±1/3) until deleted or SAP shuts down
    let sdp = SessionDescription::unmarshal(&mut Cursor::new(SDP)).into_diagnostic()?;
    sap.announce_session(sdp).await?;

    // yields `None` once SAP has shut down
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                Event::SessionFound(sa) => {
                    println!("found {} from {}", sa.sdp.session_name, sa.originating_source);
                }
                Event::SessionUpdated { previous, current } => {
                    println!("updated {} -> {}", previous.msg_id_hash, current.msg_id_hash);
                }
                Event::SessionLost(sa) => {
                    println!("lost {} from {}", sa.sdp.session_name, sa.originating_source);
                }
            }
        }
    });

    tokio::signal::ctrl_c().await.into_diagnostic()?;
    // sends the deletion of the session before returning
    sap.shutdown().await;

    Ok(())
}
```

`Sap` is cheap to clone; all clones control the same instance. Use `delete_session` with an
SDP session id, or `delete_all_sessions`, to stop announcing.

### Shutdown

SAP shuts down when `sap.shutdown()` is called on any clone of the handle, or when the last
clone is dropped. It then sends a deletion for each of its sessions and closes its socket,
and the event receiver yields `None`.

Call `sap.shutdown()` before the process exits, from wherever you handle signals or
cancellation: it waits until the deletions have been sent. Dropping the handles shuts SAP
down in the background, so the process may exit before the deletions go out. Code that needs
to wait while another task shuts SAP down can use `sap.stopped()`.

### Events

| Event | When |
|---|---|
| `SessionFound` | a session is announced for the first time |
| `SessionUpdated` | a known session is announced with a new message hash, i.e. its sender modified it |
| `SessionLost` | a session is deleted by its sender, or times out |

Sessions are identified by originating source and message hash, as in RFC 2974. If the event
receiver does not keep up, events are held back and retried rather than lost. Your own
announcements are reported too, since they are looped back by the network stack.

### Configuration

| `SapConfig` field | Default | |
|---|---|---|
| `announcement_interval` | 5 s | average time between announcements of a session |
| `announcement_jitter` | 1/3 | random variation of each interval, as a fraction of it |
| `session_timeout_intervals` | 10 | a session times out after this many of its intervals without an announcement |
| `min_session_timeout` | 60 s | lower bound for that timeout |
| `initial_session_timeout` | 1 h | timeout of a session that has been announced only once |

The defaults are tuned for AES67, which expects streams to show up and disappear within
seconds to minutes. They are considerably more aggressive than RFC 2974, which derives the
interval from the bandwidth used by all announcements and times sessions out after an hour
at the earliest.

## Limitations

- Announcements are sent and received over IPv4 multicast only, on the administratively
  scoped SAP group `239.255.255.255:9875`.
- Compressed and encrypted announcements are not supported and are ignored.
- The announcement interval is fixed rather than derived from the bandwidth used by all
  announcements, as RFC 2974 describes.

## Examples

- [`announce`](examples/announce.rs) announces the session description in
  `examples/test.sdp`: `cargo run --example announce -- <interface>`
- [`sap-browser`](examples/sap-browser.rs) publishes all discovered sessions to a
  [Worterbuch](https://crates.io/crates/worterbuch-client) server:
  `cargo run --example sap-browser -- <interface>`

## License

[AGPL-3.0-or-later](LICENSE)
