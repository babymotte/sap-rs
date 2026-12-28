/*
 *  Copyright (C) 2024 Michael Bachmann
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU Affero General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU Affero General Public License for more details.
 *
 *  You should have received a copy of the GNU Affero General Public License
 *  along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

//! A pure Rust implementation of the Session Announcement Protocol (SAP,
//! [RFC 2974](https://www.rfc-editor.org/rfc/rfc2974)), built for AES67 stream discovery.
//!
//! [`Sap`] announces sessions on the local network and reports the sessions announced
//! by others as [`Event`]s. It runs in background tasks on a tokio runtime.
//! [`encode_sap`] and [`decode_sap`] give direct access to the wire format.
//!
//! ```no_run
//! use miette::IntoDiagnostic;
//! use sap_rs::{Event, Sap, SapConfig};
//! use sdp::SessionDescription;
//! use std::io::Cursor;
//!
//! async fn run(sdp: &str) -> miette::Result<()> {
//!     let (sap, mut events) = Sap::new("eth0", SapConfig::default()).await?;
//!
//!     let sd = SessionDescription::unmarshal(&mut Cursor::new(sdp)).into_diagnostic()?;
//!     sap.announce_session(sd).await?;
//!
//!     tokio::spawn(async move {
//!         while let Some(event) = events.recv().await {
//!             if let Event::SessionFound(sa) = event {
//!                 println!("found {} from {}", sa.sdp.session_name, sa.originating_source);
//!             }
//!         }
//!     });
//!
//!     tokio::signal::ctrl_c().await.into_diagnostic()?;
//!     // sends the deletion of the session before returning
//!     sap.shutdown().await;
//!     Ok(())
//! }
//! ```

use config::jittered_interval;
use error::{Error, SapResult};
use murmur3::murmur3_32;
use sdp::SessionDescription;
use session_cache::SessionCache;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::{
    collections::HashMap,
    io::Cursor,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::LazyLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::UdpSocket,
    select,
    sync::{
        mpsc::{self, error::TrySendError},
        oneshot, watch,
    },
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval, sleep},
};
use tracing::{debug, info, trace, warn};

mod config;
pub mod error;
mod session_cache;

pub use config::SapConfig;

const DEFAULT_PAYLOAD_TYPE: &str = "application/sdp";
const DEFAULT_SAP_PORT: u16 = 9875;
const DEFAULT_MULTICAST_ADDRESS: [u8; 4] = [239, 255, 255, 255];
const EVENT_CHANNEL_CAPACITY: usize = 100;
const SOCKET_CHANNEL_CAPACITY: usize = 100;
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const SESSION_EXPIRY_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// How often the address of the interface SAP runs on is checked, so that SAP starts working on it
/// as soon as it has one, even while nothing is announced.
const ADDRESS_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// How soon the multicast group is joined again while no announcement from another host has arrived,
/// doubling up to [`MAX_REJOIN_INTERVAL`]. See [`InterfaceSource::rejoin_if_due`].
const MIN_REJOIN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_REJOIN_INTERVAL: Duration = Duration::from_secs(60);
/// Large enough for any UDP datagram, so packets are never truncated. RFC 2974 recommends
/// announcements of at most 1 KiB, but multi-stream AES67 descriptions often exceed that.
const RECV_BUFFER_SIZE: usize = 65_536;

const SAP_VERSION: u8 = 1;
const HEADER_BIT_A: u8 = 0b0001_0000;
const HEADER_BIT_T: u8 = 0b0000_0100;
const HEADER_BIT_E: u8 = 0b0000_0010;
const HEADER_BIT_C: u8 = 0b0000_0001;

// a clock set before 1970 only makes the seed less random, no reason to panic
static HASH_SEED: LazyLock<u32> = LazyLock::new(|| {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
});

/// A SAP packet: a session announcement or deletion, together with its session description.
///
/// Use [`encode_sap`] and [`decode_sap`] to convert it to and from its wire format.
#[derive(Debug, Clone)]
pub struct SessionAnnouncement {
    /// Whether this is a deletion of the session rather than an announcement (the `T` bit).
    pub deletion: bool,
    /// Whether the payload is encrypted (the `E` bit). Encrypted packets cannot be decoded.
    pub encrypted: bool,
    /// Whether the payload is zlib-compressed (the `C` bit). Compressed packets cannot be decoded.
    pub compressed: bool,
    /// Identifies the announcement together with [`originating_source`](Self::originating_source).
    /// It changes whenever the session description changes. 0 may be taken by receivers to
    /// mean that no hash is used, so [`SessionAnnouncement::new`] never produces it.
    pub msg_id_hash: u16,
    /// Authentication data, including any padding. Its length must be a multiple of 4 bytes
    /// and at most 1020 bytes, since the header carries it as a count of 32-bit words.
    /// It is passed through as is and never verified.
    pub auth_data: Option<Vec<u8>>,
    /// The address of the host that sent the announcement. This need not be the address
    /// in the session description's `o=` line.
    pub originating_source: IpAddr,
    /// The MIME type of the payload, such as `application/sdp`. It is optional on the wire;
    /// without one, the payload is an SDP.
    pub payload_type: Option<String>,
    /// The announced session description. Deletions received from others may carry only
    /// the `o=` line, in which case only [`origin`](SessionDescription::origin) is set, or no
    /// description at all, in which case this is empty.
    pub sdp: SessionDescription,
}

impl SessionAnnouncement {
    /// Creates an announcement of the given session, with payload type `application/sdp`
    /// and a message id hash computed from the session description.
    ///
    /// `originating_source` is the address of the announcing host, which need not be the
    /// address in the SDP's `o=` line.
    pub fn new(sdp: SessionDescription, originating_source: IpAddr) -> Self {
        Self {
            deletion: false,
            encrypted: false,
            compressed: false,
            msg_id_hash: sdp_hash(&sdp),
            auth_data: None,
            originating_source,
            payload_type: Some(DEFAULT_PAYLOAD_TYPE.to_owned()),
            sdp,
        }
    }

    /// Creates a deletion of the given session, see [`SessionAnnouncement::new`].
    pub fn deletion(sdp: SessionDescription, originating_source: IpAddr) -> Self {
        Self {
            deletion: true,
            ..Self::new(sdp, originating_source)
        }
    }
}

struct SapActor {
    config: SapConfig,
    rx: mpsc::Receiver<Vec<u8>>,
    active_sessions: HashMap<u64, ActiveSession>,
    event_tx: mpsc::Sender<Event>,
    dropping_events: bool,
    session_cache: SessionCache,
    msg_rx: mpsc::Receiver<Message>,
    announcement_sender: mpsc::Sender<SessionAnnouncement>,
}

/// A session announced by this host. Dropping it stops the announcement task, which then
/// sends a deletion.
struct ActiveSession {
    /// the encoded announcement, to detect unchanged re-announcements
    packet: Option<Vec<u8>>,
    /// stops the announcement task when dropped
    _stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// A change in the set of sessions announced on the network.
///
/// Sessions are identified by originating source and message id hash. Events are only
/// emitted on changes, not for every received announcement. If the receiver does not
/// keep up, events are held back rather than lost: they are retried with the next
/// announcement or expiry check.
#[derive(Debug, Clone)]
pub enum Event {
    /// A session was announced for the first time.
    SessionFound(SessionAnnouncement),
    /// A session was deleted or timed out. Carries the last announcement of the session.
    SessionLost(SessionAnnouncement),
    /// The sender modified a known session: a new message id hash was announced from the
    /// same source with the same `o=` identity (username, session id, address).
    /// The announcements are boxed to keep this variant as small as the others.
    SessionUpdated {
        /// The last announcement of the session before it was modified.
        previous: Box<SessionAnnouncement>,
        /// The announcement of the modified session.
        current: Box<SessionAnnouncement>,
    },
}

enum Message {
    AnnounceSession(Box<SessionAnnouncement>, oneshot::Sender<SapResult<()>>),
    DeleteSession(u64, oneshot::Sender<SapResult<()>>),
    DeleteAllSessions(oneshot::Sender<SapResult<()>>),
    Shutdown,
}

impl SapActor {
    async fn run(mut self) {
        let mut expiry_check = interval(SESSION_EXPIRY_CHECK_INTERVAL);
        expiry_check.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            select! {
                recv = self.msg_rx.recv() => match recv {
                    Some(Message::Shutdown) => {
                        info!("Shutdown requested, shutting down SAP actor.");
                        break;
                    }
                    Some(msg) => self.process_api_msg(msg).await,
                    None => {
                        info!("All Sap handles dropped, shutting down SAP actor.");
                        break;
                    }
                },
                _ = expiry_check.tick() => self.expire_sessions(),
                recv = self.rx.recv() => if let Some(data) = recv {
                    self.forward_announcement(&data);
                } else {
                    info!("Socket channel closed, shutting down SAP actor.");
                    break;
                },
            }
        }

        // the announcement tasks send their deletions and stop announcing once their
        // sessions are dropped; the IO loop keeps running until they are done
        self.delete_all_sessions();

        info!("SAP actor stopped.");
    }

    async fn process_api_msg(&mut self, msg: Message) {
        match msg {
            Message::AnnounceSession(sa, tx) => {
                tx.send(self.announce_session(*sa).await).ok();
            }
            Message::DeleteSession(id, tx) => {
                self.delete_session(id);
                tx.send(Ok(())).ok();
            }
            Message::DeleteAllSessions(tx) => {
                self.delete_all_sessions();
                tx.send(Ok(())).ok();
            }
            // handled in `run`
            Message::Shutdown => (),
        }
    }

    fn forward_announcement(&mut self, buf: &[u8]) {
        trace!("forwarding SAP message");
        match decode_sap(buf) {
            Ok(sap) => {
                self.session_cache.receive(sap, Instant::now(), |event| {
                    deliver_event(&self.event_tx, &mut self.dropping_events, event)
                });
            }
            Err(e) => {
                // anyone on the network can send these, so they must not flood the log
                debug!("Error decoding SAP message: {e}");
            }
        }
    }

    fn expire_sessions(&mut self) {
        self.session_cache.expire(Instant::now(), |event| {
            deliver_event(&self.event_tx, &mut self.dropping_events, event)
        });
    }

    async fn announce_session(&mut self, announcement: SessionAnnouncement) -> SapResult<()> {
        let session_id = announcement.sdp.origin.session_id;

        info!(
            "Announcing new session with hash {}.",
            announcement.msg_id_hash
        );

        let packet = encode_sap(&announcement).ok();

        if let Some(active) = self.active_sessions.get(&session_id)
            && packet.is_some()
            && active.packet == packet
        {
            // stopping and restarting would send a deletion that may reach
            // receivers after the new announcement and remove a live session
            debug!("Session {session_id} is already announced unchanged, nothing to do.");
            return Ok(());
        }

        if let Some(old) = self.active_sessions.remove(&session_id) {
            info!("Replacing active session {session_id}.");
            let ActiveSession {
                _stop: stop, task, ..
            } = old;
            drop(stop);
            // the old version's deletion is queued once its task has finished, so it is
            // guaranteed to be sent before the new version's first announcement
            task.await.ok();
        }

        let mut deletion_announcement = announcement.clone();
        deletion_announcement.deletion = true;

        let tx = self.announcement_sender.clone();
        let interval = self.config.announcement_interval;
        let jitter = self.config.announcement_jitter;

        // the task stops when the sender is dropped
        let (stop, mut stop_requested) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            // TODO RFC 2974 derives the interval from the bandwidth used by all announcements
            loop {
                if tx.send(announcement.clone()).await.is_err() {
                    // IO loop is gone, nothing left to send to
                    return;
                }

                select! {
                    _ = sleep(jittered_interval(interval, jitter)) => (),
                    _ = &mut stop_requested => break,
                }
            }

            tx.send(deletion_announcement).await.ok();
        });

        self.active_sessions.insert(
            session_id,
            ActiveSession {
                packet,
                _stop: stop,
                task,
            },
        );

        Ok(())
    }

    fn delete_session(&mut self, session_id: u64) {
        if self.active_sessions.remove(&session_id).is_some() {
            info!("Deleting active session {session_id}.");
        } else {
            debug!("No session active, nothing to delete.");
        }
    }

    fn delete_all_sessions(&mut self) {
        for (session_id, _) in self.active_sessions.drain() {
            info!("Deleting active session {session_id}.");
        }
    }
}

/// Delivers an event without waiting: a consumer that is slow or never reads events must
/// not stall the actor, and with it the API and outgoing announcements. Returns whether
/// the event was delivered.
fn deliver_event(event_tx: &mpsc::Sender<Event>, dropping_events: &mut bool, event: Event) -> bool {
    match event_tx.try_send(event) {
        Ok(()) => {
            if *dropping_events {
                info!("Event receiver caught up, forwarding SAP events again.");
                *dropping_events = false;
            }
            trace!("SAP event forwarded");
            true
        }
        Err(TrySendError::Full(_)) => {
            if !*dropping_events {
                warn!("Event receiver is not keeping up, holding back SAP events.");
                *dropping_events = true;
            }
            false
        }
        Err(TrySendError::Closed(_)) => {
            trace!("Event receiver was dropped, discarding SAP event.");
            false
        }
    }
}

async fn send_announcement(
    socket: &UdpSocket,
    multicast_addr: &SocketAddr,
    announcement: &SessionAnnouncement,
) -> SapResult<()> {
    debug!(
        "Broadcasting session description to {}:\n{}\n",
        multicast_addr,
        announcement.sdp.marshal()
    );
    let msg = encode_sap(announcement)?;
    socket.send_to(&msg, multicast_addr).await?;
    Ok(())
}

/// Announces sessions on the local network and discovers the sessions announced by others.
///
/// Created with [`Sap::new`], it runs in background tasks on the current tokio runtime.
/// The handle is cheap to clone, and all clones control the same instance.
///
/// # Shutdown
///
/// SAP shuts down when [`Sap::shutdown`] is called on any clone, or when the last clone is
/// dropped. It then stops announcing, sends a deletion for each of its sessions, and closes
/// the socket. The event receiver yields `None` from then on.
///
/// Before the process exits, call [`Sap::shutdown`]: it waits until the deletions have been
/// sent. Dropping all handles also shuts SAP down, but in the background, so the process may
/// exit before the deletions go out. To trigger shutdown from a signal, call it from wherever
/// the signal is handled:
///
/// ```no_run
/// # async fn run(sap: sap_rs::Sap) {
/// tokio::signal::ctrl_c().await.ok();
/// sap.shutdown().await;
/// # }
/// ```
#[derive(Clone)]
pub struct Sap {
    msg_tx: mpsc::Sender<Message>,
    /// the address of the interface sessions are announced on
    originating_source: IpAddr,
    /// closed once SAP has stopped and its socket is closed
    stopped: watch::Receiver<()>,
}

impl Sap {
    /// Starts SAP on the given network interface. It runs until [`Sap::shutdown`] is called
    /// or the last clone of the handle is dropped.
    ///
    /// Binds a UDP socket to port 9875 on all addresses (with `SO_REUSEADDR`, so other SAP
    /// software on the host can do the same), and joins the SAP multicast group
    /// `239.255.255.255` on the interface's first IPv4 address that is not loopback.
    /// Link-local addresses (`169.254.0.0/16`) are only used if the interface has no other.
    /// The chosen address is also the originating source of all announcements.
    /// If the interface's address changes while SAP is running (e.g. with a new DHCP lease after
    /// the link was down), announcements are sent from the new address; while the interface has
    /// no address, none are sent.
    ///
    /// The interface does not need an address yet, e.g. while its cable is unplugged: SAP then
    /// joins the multicast group, and starts discovering and announcing sessions, as soon as it
    /// has one. Sessions can be announced in the meantime.
    ///
    /// Returns the handle for announcing sessions and the receiver for the [`Event`]s about
    /// sessions on the network. The receiver may be dropped if no events are needed.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidConfig`] if `config` is invalid, see [`SapConfig`]
    /// - [`Error::NoIpAddress`] if the interface does not exist (only detected on Linux while it
    ///   has no address)
    /// - [`Error::IoError`] if the socket cannot be set up
    pub async fn new(
        iface_name: &str,
        config: SapConfig,
    ) -> SapResult<(Self, mpsc::Receiver<Event>)> {
        config.validate()?;
        let (socket, iface_ip) = create_socket(iface_name)?;
        let multicast_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(DEFAULT_MULTICAST_ADDRESS)),
            DEFAULT_SAP_PORT,
        );
        let name = iface_name.to_owned();
        let source = InterfaceSource::new(
            iface_name.to_owned(),
            Box::new(move || get_iface_ipv4(&name)),
            iface_ip,
        );

        Ok(Self::start(
            socket,
            // replaced by the interface's address when announcements are sent
            IpAddr::V4(iface_ip.unwrap_or(Ipv4Addr::UNSPECIFIED)),
            multicast_addr,
            config,
            Some(source),
        ))
    }

    /// `source` follows the address of the interface SAP runs on; without it, announcements are sent
    /// from `originating_source`.
    fn start(
        socket: UdpSocket,
        originating_source: IpAddr,
        multicast_addr: SocketAddr,
        config: SapConfig,
        source: Option<InterfaceSource>,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let (msg_tx, msg_rx) = mpsc::channel(100);
        let (socket_tx, socket_rx) = mpsc::channel(SOCKET_CHANNEL_CAPACITY);
        let (announce_tx, announce_rx) = mpsc::channel(1);
        let (stopped_tx, stopped_rx) = watch::channel(());

        tokio::spawn(
            IoLoop {
                socket,
                multicast_addr,
                source,
                socket_tx,
                announce_rx,
                _stopped: stopped_tx,
            }
            .io_loop(),
        );

        tokio::spawn(
            SapActor {
                active_sessions: HashMap::new(),
                event_tx,
                dropping_events: false,
                session_cache: SessionCache::new(&config),
                config,
                msg_rx,
                announcement_sender: announce_tx,
                rx: socket_rx,
            }
            .run(),
        );

        (
            Sap {
                msg_tx,
                originating_source,
                stopped: stopped_rx,
            },
            event_rx,
        )
    }

    /// Shuts SAP down and waits until it has stopped, see [Shutdown](Sap#shutdown).
    /// Returns immediately if it has already stopped.
    pub async fn shutdown(&self) {
        // fails only if SAP is already shutting down
        self.msg_tx.send(Message::Shutdown).await.ok();
        self.stopped().await;
    }

    /// Waits until SAP has stopped, see [Shutdown](Sap#shutdown): it has sent a deletion
    /// for each of its sessions and closed its socket.
    ///
    /// For code that waits while another task calls [`Sap::shutdown`] on a clone. Since this
    /// handle keeps SAP running, it does not complete by itself.
    pub async fn stopped(&self) {
        let mut stopped = self.stopped.clone();
        // the sender never sends, it is only dropped when SAP stops
        while stopped.changed().await.is_ok() {}
    }

    /// Starts announcing a session, repeatedly at the configured interval, until it is
    /// deleted.
    ///
    /// Sessions are identified by the session id in their `o=` line. If a session with the
    /// same id is already announced, it is replaced: a deletion of the old version is sent
    /// before the first announcement of the new one. Announcing an unchanged session again
    /// has no effect.
    ///
    /// Returns once the session is scheduled for announcement; the first announcement is
    /// sent right after.
    ///
    /// # Errors
    ///
    /// [`Error::ShuttingDown`] if SAP is shutting down or has stopped.
    pub async fn announce_session(&self, sd: SessionDescription) -> SapResult<()> {
        let sa = SessionAnnouncement::new(sd, self.originating_source);
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .send(Message::AnnounceSession(Box::new(sa), tx))
            .await?;
        rx.await?
    }

    /// Stops announcing the session with the given `o=` session id and sends a deletion
    /// for it. Does nothing if no such session is announced.
    ///
    /// # Errors
    ///
    /// [`Error::ShuttingDown`] if SAP is shutting down or has stopped.
    pub async fn delete_session(&self, session_id: u64) -> SapResult<()> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx
            .send(Message::DeleteSession(session_id, tx))
            .await?;
        rx.await?
    }

    /// Stops announcing all sessions and sends a deletion for each of them.
    ///
    /// # Errors
    ///
    /// [`Error::ShuttingDown`] if SAP is shutting down or has stopped.
    pub async fn delete_all_sessions(&self) -> SapResult<()> {
        let (tx, rx) = oneshot::channel();
        self.msg_tx.send(Message::DeleteAllSessions(tx)).await?;
        rx.await?
    }
}

/// The network interface SAP runs on, whose address can change while SAP is running, e.g. when it gets a
/// new DHCP lease after its link was down.
struct InterfaceSource {
    name: String,
    /// Looks up the interface's current IPv4 address.
    lookup: Box<dyn FnMut() -> Option<Ipv4Addr> + Send>,
    /// The address announcements are sent from, `None` while the interface has none.
    current: Option<Ipv4Addr>,
    /// When to join the multicast group again, `None` once announcements from other hosts arrive.
    next_rejoin: Option<Instant>,
    rejoin_interval: Duration,
}

impl InterfaceSource {
    fn new(
        name: String,
        lookup: Box<dyn FnMut() -> Option<Ipv4Addr> + Send>,
        current: Option<Ipv4Addr>,
    ) -> Self {
        let mut source = Self {
            name,
            lookup,
            current,
            next_rejoin: None,
            rejoin_interval: MIN_REJOIN_INTERVAL,
        };
        // the address may have been configured while the link was down, in which case the membership
        // report sent when joining got lost
        if current.is_some() {
            source.schedule_rejoins();
        }
        source
    }

    fn schedule_rejoins(&mut self) {
        self.rejoin_interval = MIN_REJOIN_INTERVAL;
        self.next_rejoin = Some(Instant::now() + self.rejoin_interval);
    }

    /// Joining a multicast group sends a membership report, which a switch with IGMP snooping needs to
    /// forward the group to the interface. When the link is down or has only just come up (e.g. while
    /// the switch port is not forwarding yet), the report is lost, and the switch only learns about the
    /// membership from the next query of the network's querier, which may be minutes away or never come.
    /// So until an announcement from another host shows that the group is received, it is joined again
    /// every now and then. Leaving it first makes the kernel send a new report.
    fn rejoin_if_due(&mut self, socket: &UdpSocket, multicast_addr: &SocketAddr) {
        let (Some(ip), Some(due), IpAddr::V4(group)) =
            (self.current, self.next_rejoin, multicast_addr.ip())
        else {
            return;
        };
        let now = Instant::now();
        if now < due {
            return;
        }
        let socket = SockRef::from(socket);
        socket.leave_multicast_v4(&group, &ip).ok();
        match socket.join_multicast_v4(&group, &ip) {
            Ok(()) => debug!(
                "No SAP announcements received on interface {} yet, joined multicast group {group} again.",
                self.name
            ),
            Err(e) => warn!(
                "Could not join multicast group {group} on interface {} again: {e}",
                self.name
            ),
        }
        self.rejoin_interval = (self.rejoin_interval * 2).min(MAX_REJOIN_INTERVAL);
        self.next_rejoin = Some(now + self.rejoin_interval);
    }

    /// A packet from another host shows that the multicast group is received.
    fn received_from(&mut self, sender: IpAddr) {
        if self.next_rejoin.is_some() && self.current.is_some_and(|ip| sender != IpAddr::V4(ip)) {
            debug!("Receiving SAP announcements on interface {}.", self.name);
            self.next_rejoin = None;
        }
    }

    /// The address to send announcements from, `None` if the interface has none. When the address has
    /// changed, the socket is moved over to the new one.
    fn update(&mut self, socket: &UdpSocket, multicast_addr: &SocketAddr) -> Option<Ipv4Addr> {
        let address = (self.lookup)();
        if address != self.current {
            match address {
                Some(ip) => {
                    let socket = SockRef::from(socket);
                    // the outgoing interface is selected by its address, which is gone
                    if let Err(e) = socket.set_multicast_if_v4(&ip) {
                        warn!("Could not send SAP announcements from {ip}: {e}");
                    }
                    // the membership may have been dropped together with the old address; where it
                    // was kept, joining again fails, which is fine
                    if let IpAddr::V4(group) = multicast_addr.ip()
                        && let Err(e) = socket.join_multicast_v4(&group, &ip)
                    {
                        debug!("Could not join multicast group {group} on {ip} again: {e}");
                    }
                    info!(
                        "Interface {} now has address {ip}, announcing sessions from it.",
                        self.name
                    );
                    self.schedule_rejoins();
                }
                None => warn!(
                    "Interface {} has no IPv4 address, not announcing sessions until it has one again.",
                    self.name
                ),
            }
            self.current = address;
        }
        self.current
    }
}

struct IoLoop {
    socket: UdpSocket,
    multicast_addr: SocketAddr,
    /// `None` to send from the originating source the announcements were created with.
    source: Option<InterfaceSource>,
    socket_tx: mpsc::Sender<Vec<u8>>,
    announce_rx: mpsc::Receiver<SessionAnnouncement>,
    /// dropped when the loop ends, which tells `Sap::stopped` that SAP has stopped
    _stopped: watch::Sender<()>,
}
impl IoLoop {
    async fn io_loop(mut self) {
        // on the heap, to keep the size of this future small
        let mut buf = vec![0; RECV_BUFFER_SIZE];
        let mut address_check = interval(ADDRESS_CHECK_INTERVAL);
        address_check.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            select! {
                // joins the multicast group once the interface has an address, also while nothing is
                // announced
                _ = address_check.tick(), if self.source.is_some() => {
                    if let Some(source) = &mut self.source {
                        source.update(&self.socket, &self.multicast_addr);
                        source.rejoin_if_due(&self.socket, &self.multicast_addr);
                    }
                },
                // IO errors are logged, never returned: a transient network problem must not
                // end the loop, which would stop SAP
                recv = self.socket.recv_from(&mut buf) => match recv {
                    Ok((len, sender)) => {
                        if let Some(source) = &mut self.source {
                            source.received_from(sender.ip());
                        }
                        // never await the actor here, so receiving cannot hold up sending
                        match self.socket_tx.try_send(buf[..len].to_vec()) {
                            Ok(()) => (),
                            Err(TrySendError::Full(_)) => warn!("SAP actor is not keeping up, dropping received packet."),
                            // the actor is gone, but announcement tasks may still have
                            // deletions to send: keep going until announce_rx is closed
                            Err(TrySendError::Closed(_)) => trace!("SAP actor stopped, discarding received packet."),
                        }
                    }
                    Err(e) => {
                        warn!("Error receiving SAP packet: {e}");
                        // avoid spinning if the error persists
                        sleep(RECV_ERROR_BACKOFF).await;
                    }
                },
                recv = self.announce_rx.recv() => if let Some(mut announcement) = recv {
                    if let Some(source) = &mut self.source {
                        match source.update(&self.socket, &self.multicast_addr) {
                            Some(ip) => announcement.originating_source = IpAddr::V4(ip),
                            // nothing can be sent without an address; the announcement is repeated
                            // at the next interval anyway
                            None => continue,
                        }
                    }
                    // a failed announcement is repeated at the next interval anyway
                    if let Err(e) = send_announcement(&self.socket, &self.multicast_addr, &announcement).await {
                        warn!("Error sending SAP announcement {}: {e}", announcement.msg_id_hash);
                    }
                } else {
                    break;
                },
            }
        }

        info!("SAP socket closed.");
    }
}

/// Decodes a SAP packet (RFC 2974).
///
/// Deletions are accepted with an incomplete session description: one with just the `o=`
/// line, or none at all. Authentication data is returned as is, without verification.
///
/// # Errors
///
/// - [`Error::MalformedPacket`] if the packet is too short or its payload cannot be split
///   into payload type and session description
/// - [`Error::UnsupportedVersion`] if the SAP version is not 1
/// - [`Error::NotImplemented`] if the payload is encrypted or compressed
/// - [`Error::UnsupportedPayloadType`] if the payload is not `application/sdp`
/// - [`Error::SdpParseError`] if the session description is invalid
pub fn decode_sap(msg: &[u8]) -> SapResult<SessionAnnouncement> {
    let mut min_length = 4;

    if msg.len() < min_length {
        return Err(Error::MalformedPacket(msg.to_owned()));
    }

    let header = msg[0];
    let auth_len = msg[1];
    let msg_id_hash = u16::from_be_bytes([msg[2], msg[3]]);

    // header layout (RFC 2974): V V V A R T E C
    let version = header >> 5;
    if version != SAP_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }

    let ipv6 = header & HEADER_BIT_A != 0;
    // R (reserved) bit is ignored by receivers
    let deletion = header & HEADER_BIT_T != 0;
    let encrypted = header & HEADER_BIT_E != 0;
    let compressed = header & HEADER_BIT_C != 0;

    // TODO implement decryption
    if encrypted {
        return Err(Error::NotImplemented("encryption"));
    }
    // TODO implement decompression
    if compressed {
        return Err(Error::NotImplemented("compression"));
    }

    if ipv6 {
        min_length += 16;
    } else {
        min_length += 4;
    }

    if msg.len() < min_length {
        return Err(Error::MalformedPacket(msg.to_owned()));
    }

    let originating_source = if ipv6 {
        let bits = u128::from_be_bytes([
            msg[4], msg[5], msg[6], msg[7], msg[8], msg[9], msg[10], msg[11], msg[12], msg[13],
            msg[14], msg[15], msg[16], msg[17], msg[18], msg[19],
        ]);
        IpAddr::V6(Ipv6Addr::from_bits(bits))
    } else {
        let bits = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
        IpAddr::V4(Ipv4Addr::from_bits(bits))
    };

    let auth_data_start = min_length;

    // auth length is given in 32-bit words (RFC 2974)
    min_length += auth_len as usize * 4;

    // a deletion is identified by originating source and hash alone, so its payload may be empty
    if msg.len() < min_length || (!deletion && msg.len() == min_length) {
        return Err(Error::MalformedPacket(msg.to_owned()));
    }

    let auth_data = if auth_len > 0 {
        Some(msg[auth_data_start..min_length].to_vec())
    } else {
        None
    };

    let (payload_type, payload) =
        split_payload(&msg[min_length..]).ok_or_else(|| Error::MalformedPacket(msg.to_owned()))?;

    if let Some(payload_type) = &payload_type
        && !is_sdp_payload_type(payload_type)
    {
        return Err(Error::UnsupportedPayloadType(payload_type.clone()));
    }

    // some senders pad the payload with NUL bytes
    let payload = payload.trim_end_matches('\0');
    let sdp = match SessionDescription::unmarshal(&mut Cursor::new(payload)) {
        Ok(sdp) => sdp,
        Err(e) if deletion => deletion_sdp(payload).ok_or(e)?,
        Err(e) => return Err(e.into()),
    };

    Ok(SessionAnnouncement {
        deletion,
        encrypted,
        compressed,
        msg_id_hash,
        auth_data,
        originating_source,
        payload_type,
        sdp,
    })
}

/// Splits a SAP payload into its optional payload type and the actual payload.
///
/// Per RFC 2974, the payload type is optional and terminated by a NUL byte. If it is
/// missing, the payload must be an SDP, which always starts with `v=0`.
fn split_payload(payload: &[u8]) -> Option<(Option<String>, String)> {
    // deletions may carry just the origin line, or no payload at all
    if payload.is_empty() || payload.starts_with(b"v=0") || payload.starts_with(b"o=") {
        return Some((None, String::from_utf8_lossy(payload).into_owned()));
    }

    let nul = payload.iter().position(|&b| b == 0)?;
    let payload_type = std::str::from_utf8(&payload[..nul]).ok()?.to_owned();
    let payload = String::from_utf8_lossy(&payload[nul + 1..]).into_owned();

    Some((Some(payload_type), payload))
}

/// Builds the session description of a deletion whose payload is not a complete SDP.
///
/// Senders may reduce a deletion's payload to the `o=` line (RFC 2974), or omit it.
/// The result carries the origin if there is one and is otherwise empty.
fn deletion_sdp(payload: &str) -> Option<SessionDescription> {
    if payload.trim().is_empty() {
        return Some(SessionDescription::default());
    }

    let origin_line = payload.lines().find(|line| line.starts_with("o="))?;
    // let the sdp crate parse and validate the origin line
    let minimal_sdp = format!("v=0\r\n{}\r\ns=-\r\nt=0 0\r\n", origin_line.trim_end());
    let origin = SessionDescription::unmarshal(&mut Cursor::new(minimal_sdp))
        .ok()?
        .origin;

    Some(SessionDescription {
        origin,
        ..Default::default()
    })
}

/// Media types are case-insensitive and may carry parameters, e.g. `application/sdp; charset=utf-8`.
fn is_sdp_payload_type(payload_type: &str) -> bool {
    payload_type
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(DEFAULT_PAYLOAD_TYPE))
}

/// Encodes a SAP packet (RFC 2974).
///
/// The payload is written as is: setting [`encrypted`](SessionAnnouncement::encrypted)
/// or [`compressed`](SessionAnnouncement::compressed) only sets the corresponding flag,
/// it does not encrypt or compress anything.
///
/// # Errors
///
/// [`Error::InvalidAuthDataLength`] if the authentication data is not a multiple of 4 bytes
/// long, or longer than 1020 bytes.
pub fn encode_sap(msg: &SessionAnnouncement) -> SapResult<Vec<u8>> {
    let (a, originating_source): (u8, &[u8]) = match msg.originating_source {
        IpAddr::V4(addr) => (0, &addr.octets()),
        IpAddr::V6(addr) => (HEADER_BIT_A, &addr.octets()),
    };
    let t = if msg.deletion { HEADER_BIT_T } else { 0 };
    let e = if msg.encrypted { HEADER_BIT_E } else { 0 };
    let c = if msg.compressed { HEADER_BIT_C } else { 0 };
    let header = SAP_VERSION << 5 | a | t | e | c;
    let auth_data = msg.auth_data.as_deref().unwrap_or_default();
    if !auth_data.len().is_multiple_of(4) {
        return Err(Error::InvalidAuthDataLength(auth_data.len()));
    }
    let auth_len = u8::try_from(auth_data.len() / 4)
        .map_err(|_| Error::InvalidAuthDataLength(auth_data.len()))?;
    let msg_id_hash = msg.msg_id_hash.to_be_bytes();

    let mut data = Vec::new();
    data.push(header);
    data.push(auth_len);
    data.extend_from_slice(&msg_id_hash);
    data.extend_from_slice(originating_source);
    data.extend_from_slice(auth_data);
    if let Some(payload_type) = &msg.payload_type {
        data.extend_from_slice(payload_type.as_bytes());
        data.push(b'\0');
    }
    data.extend_from_slice(msg.sdp.marshal().as_bytes());

    Ok(data)
}

fn sdp_hash(sdp: &SessionDescription) -> u16 {
    trace!("computing message hash");
    // reading from memory cannot fail
    let hash = murmur3_32(&mut Cursor::new(sdp.marshal()), *HASH_SEED).unwrap_or_default();
    nonzero_hash(hash)
}

/// Truncates a hash to the 16 bits of the message id hash, avoiding 0: receivers may take
/// a zero hash to mean that none is used (RFC 2974).
fn nonzero_hash(hash: u32) -> u16 {
    match hash as u16 {
        0 => 1,
        hash => hash,
    }
}

fn get_iface_ipv4(iface_name: &str) -> Option<Ipv4Addr> {
    let addrs = if_addrs::get_if_addrs()
        .ok()?
        .into_iter()
        .filter(|iface| iface.name == iface_name)
        .filter_map(|iface| match iface.addr.ip() {
            IpAddr::V4(addr) => Some(addr),
            IpAddr::V6(_) => None,
        });
    select_ipv4(addrs)
}

/// Picks the first usable address, falling back to the first link-local one if there is no
/// other.
fn select_ipv4(addrs: impl IntoIterator<Item = Ipv4Addr>) -> Option<Ipv4Addr> {
    let mut link_local = None;
    for addr in addrs {
        if addr.is_loopback() || addr.is_broadcast() {
            continue;
        }
        if !addr.is_link_local() {
            return Some(addr);
        }
        link_local.get_or_insert(addr);
    }
    link_local
}

/// Whether a network interface exists. Only Linux can tell this for an interface without an address;
/// elsewhere such an interface is assumed to exist.
fn interface_exists(iface_name: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        // unlike /sys/class/net, this lists the interfaces of the process's network namespace
        std::fs::read_to_string("/proc/self/net/dev").is_ok_and(|dev| {
            dev.lines()
                .filter_map(|line| line.split_once(':'))
                .any(|(name, _)| name.trim() == iface_name)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = iface_name;
        true
    }
}

/// Creates the SAP socket on the given interface and returns it along with the interface's IPv4
/// address. Without an address, e.g. while the interface's link is down, the socket only joins the
/// multicast group once the interface has one, see [`InterfaceSource::update`].
fn create_socket(iface_name: &str) -> SapResult<(UdpSocket, Option<Ipv4Addr>)> {
    let multicast_addr = Ipv4Addr::from(DEFAULT_MULTICAST_ADDRESS);
    let iface_ip = get_iface_ipv4(iface_name);
    if iface_ip.is_none() && !interface_exists(iface_name) {
        return Err(Error::NoIpAddress(iface_name.to_owned()));
    }
    let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_SAP_PORT);

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(local_addr))?;
    match iface_ip {
        Some(iface_ip) => {
            socket.join_multicast_v4(&multicast_addr, &iface_ip)?;
            socket.set_multicast_if_v4(&iface_ip)?;
            info!(
                "SAP socket joined multicast group {} on interface {} with IP {}.",
                multicast_addr, iface_name, iface_ip
            );
        }
        None => info!(
            "Interface {iface_name} has no IPv4 address yet, SAP starts working on it once it has one."
        ),
    }

    let socket = UdpSocket::from_std(socket.into())?;

    Ok((socket, iface_ip))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    use super::*;

    #[test]
    fn sdp_gets_hashed_correctly() {
        let sdp = SessionDescription::unmarshal(&mut Cursor::new(
            "v=0
o=- 123456 123458 IN IP4 10.0.1.2
s=My sample flow
i=4 channels: c1, c2, c3, c4
t=0 0
a=recvonly
m=audio 5004 RTP/AVP 98
c=IN IP4 239.69.11.44/32
a=rtpmap:98 L24/48000/4
a=ptime:1
a=ts-refclk:ptp=IEEE1588-2008:00-11-22-FF-FE-33-44-55:0
a=mediaclk:direct=0",
        ))
        .unwrap();
        assert!(sdp_hash(&sdp) != 0);
    }

    #[test]
    fn encode_decode_roundtrip_is_successful() {
        let sdp = "v=0
o=- 123456 123458 IN IP4 10.0.1.2
s=My sample flow
i=4 channels: c1, c2, c3, c4
t=0 0
a=recvonly
m=audio 5004 RTP/AVP 98
c=IN IP4 239.69.11.44/32
a=rtpmap:98 L24/48000/4
a=ptime:1
a=ts-refclk:ptp=IEEE1588-2008:00-11-22-FF-FE-33-44-55:0
a=mediaclk:direct=0
";

        for deletion in [false, true] {
            for payload_type in [None, Some(DEFAULT_PAYLOAD_TYPE.to_owned())] {
                let sa = SessionAnnouncement {
                    auth_data: None,
                    payload_type,
                    compressed: false,
                    deletion,
                    encrypted: false,
                    msg_id_hash: 1234,
                    originating_source: "127.0.0.1".parse().unwrap(),
                    sdp: SessionDescription::unmarshal(&mut Cursor::new(sdp)).unwrap(),
                };

                let decoded = decode_sap(&encode_sap(&sa).unwrap()).unwrap();

                assert_eq!(sa.auth_data, decoded.auth_data);
                assert_eq!(sa.compressed, decoded.compressed);
                assert_eq!(sa.deletion, decoded.deletion);
                assert_eq!(sa.encrypted, decoded.encrypted);
                assert_eq!(sa.msg_id_hash, decoded.msg_id_hash);
                assert_eq!(sa.originating_source, decoded.originating_source);
                assert_eq!(sa.payload_type, decoded.payload_type);
                assert_eq!(decoded.sdp.marshal().replace('\r', ""), sdp);
            }
        }
    }

    /// Runs a test with a time limit, so that a test that hangs fails instead.
    async fn run_test(test: impl Future<Output = ()>) {
        tokio::time::timeout(Duration::from_secs(10), test)
            .await
            .expect("test timed out");
    }

    /// Starts SAP on the given socket, announcing to `multicast_addr` from `LOCALHOST`.
    fn start_sap(
        socket: UdpSocket,
        multicast_addr: SocketAddr,
        config: SapConfig,
    ) -> (Sap, mpsc::Receiver<Event>) {
        Sap::start(socket, LOCALHOST, multicast_addr, config, None)
    }

    const MINIMAL_SDP: &str = "v=0\r\no=- 1 1 IN IP4 10.0.1.2\r\ns=x\r\nt=0 0\r\n";
    const TEST_SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
    const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn encoded_header_has_rfc_2974_bit_layout() {
        let mut sa = SessionAnnouncement::new(
            SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap(),
            TEST_SOURCE,
        );

        assert_eq!(encode_sap(&sa).unwrap()[0], 0b0010_0000);

        sa.deletion = true;
        sa.originating_source = "fe80::1".parse().unwrap();
        assert_eq!(encode_sap(&sa).unwrap()[0], 0b0011_0100);
    }

    #[test]
    fn ipv6_packet_is_decoded_correctly() {
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut packet = vec![0b0011_0000, 0, 0x12, 0x34];
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(b"application/sdp\0");
        packet.extend_from_slice(MINIMAL_SDP.as_bytes());

        let decoded = decode_sap(&packet).unwrap();

        assert_eq!(decoded.originating_source, IpAddr::V6(source));
        assert_eq!(decoded.msg_id_hash, 0x1234);
        assert!(!decoded.deletion);
        assert_eq!(decoded.payload_type.as_deref(), Some("application/sdp"));
    }

    #[test]
    fn reserved_bit_is_ignored() {
        let mut packet = vec![0b0010_1000, 0, 0x12, 0x34, 10, 0, 1, 2];
        packet.extend_from_slice(MINIMAL_SDP.as_bytes());

        let decoded = decode_sap(&packet).unwrap();

        assert_eq!(
            decoded.originating_source,
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))
        );
    }

    #[test]
    fn auth_length_is_decoded_as_32_bit_words() {
        let auth = [0x20, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef];
        let mut packet = vec![0b0010_0000, 2, 0x12, 0x34, 10, 0, 1, 2];
        packet.extend_from_slice(&auth);
        packet.extend_from_slice(b"application/sdp\0");
        packet.extend_from_slice(MINIMAL_SDP.as_bytes());

        let decoded = decode_sap(&packet).unwrap();

        assert_eq!(decoded.auth_data.as_deref(), Some(&auth[..]));
        assert_eq!(decoded.payload_type.as_deref(), Some("application/sdp"));
    }

    #[test]
    fn auth_data_is_encoded_with_length_in_32_bit_words() {
        let mut sa = SessionAnnouncement::new(
            SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap(),
            TEST_SOURCE,
        );
        let auth = vec![0x20, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef];
        sa.auth_data = Some(auth.clone());

        let packet = encode_sap(&sa).unwrap();

        assert_eq!(packet[1], 2);
        assert_eq!(&packet[8..16], &auth[..]);
        assert_eq!(decode_sap(&packet).unwrap().auth_data, Some(auth));
    }

    #[test]
    fn auth_data_with_invalid_length_is_rejected() {
        let mut sa = SessionAnnouncement::new(
            SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap(),
            TEST_SOURCE,
        );

        sa.auth_data = Some(vec![0; 5]);
        assert!(matches!(
            encode_sap(&sa),
            Err(Error::InvalidAuthDataLength(5))
        ));

        sa.auth_data = Some(vec![0; 1024]);
        assert!(matches!(
            encode_sap(&sa),
            Err(Error::InvalidAuthDataLength(1024))
        ));

        sa.auth_data = Some(vec![0; 1020]);
        assert_eq!(encode_sap(&sa).unwrap()[1], 255);
    }

    /// Regression test: incoming packets that nobody reads as events must not
    /// stall the API or outgoing announcements.
    #[tokio::test(flavor = "current_thread")]
    async fn undrained_event_receiver_does_not_block_announcing() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sap_addr = socket.local_addr().unwrap();

            // keep the event receiver alive, but never read from it
            let (sap, _events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());

            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            let packet = encode_sap(&SessionAnnouncement::new(sd.clone(), TEST_SOURCE)).unwrap();
            for _ in 0..300 {
                peer.send_to(&packet, sap_addr).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100)).await;

            tokio::time::timeout(Duration::from_secs(1), sap.announce_session(sd))
                .await
                .expect("announce_session blocked")
                .unwrap();

            let mut buf = [0; 2048];
            let len = tokio::time::timeout(Duration::from_secs(1), peer.recv(&mut buf))
                .await
                .expect("no announcement was sent")
                .unwrap();
            assert!(!decode_sap(&buf[..len]).unwrap().deletion);
        })
        .await;
    }

    /// Regression test: a failing send must neither end the IO loop nor crash the app.
    #[tokio::test(flavor = "current_thread")]
    async fn send_error_does_not_end_io_loop() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sap_addr = socket.local_addr().unwrap();

            // an IPv6 destination on an IPv4 socket: every send fails
            let (sap, mut events) =
                start_sap(socket, "[::1]:9875".parse().unwrap(), SapConfig::default());

            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd.clone()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;

            let packet = encode_sap(&SessionAnnouncement::new(sd, TEST_SOURCE)).unwrap();
            peer.send_to(&packet, sap_addr).await.unwrap();

            let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .expect("IO loop stopped receiving");
            assert!(matches!(event, Some(Event::SessionFound(_))));
        })
        .await;
    }

    async fn recv_sap(socket: &UdpSocket, timeout: Duration) -> Option<SessionAnnouncement> {
        let mut buf = [0; 2048];
        let len = tokio::time::timeout(timeout, socket.recv(&mut buf))
            .await
            .ok()?
            .unwrap();
        Some(decode_sap(&buf[..len]).unwrap())
    }

    /// The configured announcement interval is used, with jitter.
    #[tokio::test(flavor = "current_thread")]
    async fn session_is_announced_at_configured_interval() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let config = SapConfig {
                announcement_interval: Duration::from_millis(100),
                announcement_jitter: 0.2,
                ..Default::default()
            };
            let (sap, _events) = start_sap(socket, peer.local_addr().unwrap(), config);
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd).await.unwrap();

            // the first announcement goes out immediately
            recv_sap(&peer, Duration::from_millis(50)).await.unwrap();
            let start = Instant::now();
            for _ in 0..5 {
                recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            }
            let elapsed = start.elapsed();

            // 5 intervals of 80..120 ms each, with some slack for scheduling
            assert!(elapsed >= Duration::from_millis(400), "{elapsed:?}");
            assert!(elapsed < Duration::from_millis(800), "{elapsed:?}");
        })
        .await;
    }

    /// Regression test: dropping the last `Sap` handle must delete all announced
    /// sessions and stop announcing them.
    #[tokio::test(flavor = "current_thread")]
    async fn dropping_sap_deletes_sessions_and_stops_announcing() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sap_addr = socket.local_addr().unwrap();

            let config = SapConfig {
                announcement_interval: Duration::from_millis(100),
                ..Default::default()
            };
            let (sap, _events) = start_sap(socket, peer.local_addr().unwrap(), config);
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd.clone()).await.unwrap();

            let announcement = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            assert!(!announcement.deletion);

            drop(sap);

            // announcements sent before the drop may still be in flight
            let deletion = loop {
                let packet = recv_sap(&peer, Duration::from_secs(1))
                    .await
                    .expect("no deletion was sent");
                if packet.deletion {
                    break packet;
                }
            };
            assert_eq!(deletion.msg_id_hash, announcement.msg_id_hash);

            // incoming traffic after the drop must not crash anything
            let packet = encode_sap(&SessionAnnouncement::new(sd, TEST_SOURCE)).unwrap();
            peer.send_to(&packet, sap_addr).await.unwrap();

            // several announcement intervals
            assert!(
                recv_sap(&peer, Duration::from_millis(500)).await.is_none(),
                "session is still being announced"
            );
        })
        .await;
    }

    /// Regression test: on shutdown, deletions must go out even while packets
    /// keep arriving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_sends_deletion_under_incoming_traffic() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let flooder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sap_addr = socket.local_addr().unwrap();

            let (sap, _events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd.clone()).await.unwrap();
            let announcement = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();

            let packet = encode_sap(&SessionAnnouncement::new(sd, TEST_SOURCE)).unwrap();
            tokio::spawn(async move {
                loop {
                    flooder.send_to(&packet, sap_addr).await.ok();
                    tokio::task::yield_now().await;
                }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;

            sap.shutdown().await;

            let deletion = recv_sap(&peer, Duration::from_secs(1))
                .await
                .expect("no deletion was sent");
            assert!(deletion.deletion);
            assert_eq!(deletion.msg_id_hash, announcement.msg_id_hash);
        })
        .await;
    }

    #[test]
    fn link_local_address_is_only_a_fallback() {
        let loopback = Ipv4Addr::LOCALHOST;
        let link_local = Ipv4Addr::new(169, 254, 24, 15);
        let other_link_local = Ipv4Addr::new(169, 254, 1, 1);
        let routable = Ipv4Addr::new(192, 168, 1, 2);

        assert_eq!(select_ipv4([link_local, routable]), Some(routable));
        assert_eq!(select_ipv4([routable, link_local]), Some(routable));
        assert_eq!(
            select_ipv4([loopback, link_local, other_link_local]),
            Some(link_local)
        );
        assert_eq!(select_ipv4([loopback]), None);
        assert_eq!(select_ipv4([]), None);
    }

    fn ipv4_packet(header: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![header, 0, 0x12, 0x34, 10, 0, 1, 2];
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn payload_without_type_and_with_nul_padding_is_decoded() {
        let payload = [MINIMAL_SDP.as_bytes(), &[0, 0, 0]].concat();

        let decoded = decode_sap(&ipv4_packet(0b0010_0000, &payload)).unwrap();

        assert_eq!(decoded.payload_type, None);
        assert_eq!(decoded.sdp.session_name, "x");
    }

    #[test]
    fn payload_type_with_parameters_is_accepted() {
        let payload = [b"Application/SDP; charset=utf-8\0", MINIMAL_SDP.as_bytes()].concat();

        let decoded = decode_sap(&ipv4_packet(0b0010_0000, &payload)).unwrap();

        assert_eq!(
            decoded.payload_type.as_deref(),
            Some("Application/SDP; charset=utf-8")
        );
    }

    #[test]
    fn non_sdp_payload_type_is_rejected() {
        let payload = b"application/x-other\0some payload";

        assert!(matches!(
            decode_sap(&ipv4_packet(0b0010_0000, payload)),
            Err(Error::UnsupportedPayloadType(t)) if t == "application/x-other"
        ));
    }

    #[test]
    fn payload_without_type_or_sdp_is_rejected() {
        assert!(matches!(
            decode_sap(&ipv4_packet(0b0010_0000, b"not an sdp")),
            Err(Error::MalformedPacket(_))
        ));
    }

    #[test]
    fn compressed_packet_is_reported_as_unsupported_compression() {
        assert!(matches!(
            decode_sap(&ipv4_packet(0b0010_0001, MINIMAL_SDP.as_bytes())),
            Err(Error::NotImplemented("compression"))
        ));
    }

    /// Regression test: re-announcing an unchanged session must not send a deletion,
    /// which could reach receivers after the new announcement and remove a live session.
    #[tokio::test(flavor = "current_thread")]
    async fn reannouncing_unchanged_session_sends_nothing() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let (sap, _events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd.clone()).await.unwrap();
            assert!(
                !recv_sap(&peer, Duration::from_secs(1))
                    .await
                    .unwrap()
                    .deletion
            );

            sap.announce_session(sd).await.unwrap();

            // well within the 5 s announcement interval
            let packet = recv_sap(&peer, Duration::from_secs(1)).await;
            assert!(
                packet.is_none(),
                "unexpected packet: deletion = {:?}",
                packet.map(|p| p.deletion)
            );
        })
        .await;
    }

    /// Regression test: when a session changes, the deletion of the old version must be
    /// sent before the first announcement of the new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reannouncing_changed_session_deletes_old_version_first() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let (sap, _events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd).await.unwrap();
            let old = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();

            let changed = MINIMAL_SDP.replace("s=x", "s=y");
            let sd = SessionDescription::unmarshal(&mut Cursor::new(changed)).unwrap();
            sap.announce_session(sd).await.unwrap();

            let first = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            let second = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            assert!(
                first.deletion,
                "new version was announced before the old one was deleted"
            );
            assert_eq!(first.msg_id_hash, old.msg_id_hash);
            assert!(!second.deletion);
            assert_eq!(second.sdp.session_name, "y");
        })
        .await;
    }

    const ORIGIN_LINE: &str = "o=- 1 7 IN IP4 10.0.1.2\r\n";
    const DELETION: u8 = 0b0010_0100;

    fn assert_origin(sa: &SessionAnnouncement) {
        assert_eq!(sa.sdp.origin.session_id, 1);
        assert_eq!(sa.sdp.origin.session_version, 7);
        assert_eq!(sa.sdp.origin.unicast_address, "10.0.1.2");
    }

    #[test]
    fn deletion_with_only_origin_line_is_decoded() {
        let decoded = decode_sap(&ipv4_packet(DELETION, ORIGIN_LINE.as_bytes())).unwrap();

        assert!(decoded.deletion);
        assert_eq!(decoded.payload_type, None);
        assert_origin(&decoded);
    }

    #[test]
    fn deletion_with_payload_type_and_partial_sdp_is_decoded() {
        let payload = format!("application/sdp\0v=0\r\n{ORIGIN_LINE}");

        let decoded = decode_sap(&ipv4_packet(DELETION, payload.as_bytes())).unwrap();

        assert!(decoded.deletion);
        assert_origin(&decoded);
    }

    #[test]
    fn deletion_with_empty_payload_is_decoded() {
        let decoded = decode_sap(&ipv4_packet(DELETION, b"")).unwrap();

        assert!(decoded.deletion);
        assert_eq!(decoded.msg_id_hash, 0x1234);
    }

    #[test]
    fn deletion_with_garbage_payload_is_rejected() {
        assert!(decode_sap(&ipv4_packet(DELETION, b"application/sdp\0garbage")).is_err());
    }

    #[test]
    fn announcement_with_only_origin_line_is_rejected() {
        assert!(decode_sap(&ipv4_packet(0b0010_0000, ORIGIN_LINE.as_bytes())).is_err());
    }

    /// Regression test: announcements larger than 1 KiB must be received in full.
    #[tokio::test(flavor = "current_thread")]
    async fn large_announcement_is_received_in_full() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sap_addr = socket.local_addr().unwrap();

            let (_sap, mut events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());

            // ~5 KiB, like a multi-stream AES67 description
            let mut sdp = MINIMAL_SDP.to_owned();
            for i in 0..150 {
                sdp.push_str(&format!("a=x-attribute-{i:03}:some value\r\n"));
            }
            let sd = SessionDescription::unmarshal(&mut Cursor::new(sdp)).unwrap();
            let packet = encode_sap(&SessionAnnouncement::new(sd, TEST_SOURCE)).unwrap();
            assert!(packet.len() > 4000);
            peer.send_to(&packet, sap_addr).await.unwrap();

            let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .expect("no event was received")
                .unwrap();
            let Event::SessionFound(sa) = event else {
                panic!("unexpected deletion");
            };
            assert_eq!(sa.sdp.attributes.len(), 150);
            assert_eq!(sa.sdp.attributes[149].key, "x-attribute-149");
        })
        .await;
    }

    /// Repeated announcements are reported once, and a deletion as lost.
    #[tokio::test(flavor = "current_thread")]
    async fn events_are_emitted_only_on_changes() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sap_addr = socket.local_addr().unwrap();

            let (_sap, mut events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());

            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            let mut sa = SessionAnnouncement::new(sd, TEST_SOURCE);
            let announcement = encode_sap(&sa).unwrap();
            sa.deletion = true;
            let deletion = encode_sap(&sa).unwrap();

            for packet in [&announcement, &announcement, &announcement, &deletion] {
                peer.send_to(packet, sap_addr).await.unwrap();
            }

            let mut received = Vec::new();
            while let Ok(Some(event)) =
                tokio::time::timeout(Duration::from_millis(200), events.recv()).await
            {
                received.push(match event {
                    Event::SessionFound(sa) => ("found", sa.msg_id_hash),
                    Event::SessionLost(sa) => ("lost", sa.msg_id_hash),
                    Event::SessionUpdated { current, .. } => ("updated", current.msg_id_hash),
                });
            }
            assert_eq!(
                received,
                [("found", sa.msg_id_hash), ("lost", sa.msg_id_hash)]
            );
        })
        .await;
    }

    #[test]
    fn zero_hash_is_avoided() {
        assert_eq!(nonzero_hash(0), 1);
        // only the lower 16 bits are used
        assert_eq!(nonzero_hash(0x1234_0000), 1);
        assert_eq!(nonzero_hash(0x1234_5678), 0x5678);
    }

    /// The originating source is the announcing interface's address, whatever the SDP's
    /// origin says: it may hold another address, or a host name.
    #[tokio::test(flavor = "current_thread")]
    async fn originating_source_is_interface_address() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let (sap, _events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());

            for sdp in [
                MINIMAL_SDP.to_owned(),
                MINIMAL_SDP.replace("o=- 1 1 IN IP4 10.0.1.2", "o=- 2 1 IN IP4 sender.local"),
            ] {
                let sd = SessionDescription::unmarshal(&mut Cursor::new(sdp)).unwrap();
                sap.announce_session(sd).await.unwrap();
                let announcement = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
                assert!(!announcement.deletion);
                assert_eq!(announcement.originating_source, LOCALHOST);
            }
        })
        .await;
    }

    /// When the interface's address changes, announcements are sent from the new one; while it has
    /// none, nothing is sent.
    #[tokio::test(flavor = "current_thread")]
    async fn originating_source_follows_interface_address() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let address = std::sync::Arc::new(std::sync::Mutex::new(Some(Ipv4Addr::LOCALHOST)));
            let lookup_address = address.clone();
            let source = InterfaceSource::new(
                "test".to_owned(),
                Box::new(move || *lookup_address.lock().unwrap()),
                Some(Ipv4Addr::LOCALHOST),
            );
            let config = SapConfig {
                announcement_interval: Duration::from_millis(100),
                announcement_jitter: 0.2,
                ..Default::default()
            };
            let (sap, _events) = Sap::start(
                socket,
                LOCALHOST,
                peer.local_addr().unwrap(),
                config,
                Some(source),
            );
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd).await.unwrap();

            let first = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            assert_eq!(first.originating_source, LOCALHOST);

            // the link goes down and the address is removed
            *address.lock().unwrap() = None;
            // one announcement may already be on its way
            recv_sap(&peer, Duration::from_millis(150)).await;
            assert!(recv_sap(&peer, Duration::from_millis(300)).await.is_none());

            // a new address is assigned
            let new_address = Ipv4Addr::new(127, 0, 0, 2);
            *address.lock().unwrap() = Some(new_address);
            let next = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            assert_eq!(next.originating_source, IpAddr::V4(new_address));
        })
        .await;
    }

    /// SAP started on an interface without an address checks for one regularly, even while
    /// nothing is announced, and announces once it has one.
    #[tokio::test(flavor = "current_thread")]
    async fn announcements_start_once_the_interface_has_an_address() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let address = std::sync::Arc::new(std::sync::Mutex::new(None));
            let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (lookup_address, lookup_count) = (address.clone(), lookups.clone());
            let source = InterfaceSource::new(
                "test".to_owned(),
                Box::new(move || {
                    lookup_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    *lookup_address.lock().unwrap()
                }),
                None,
            );
            let config = SapConfig {
                announcement_interval: Duration::from_millis(100),
                announcement_jitter: 0.2,
                ..Default::default()
            };
            let (sap, _events) = Sap::start(
                socket,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                peer.local_addr().unwrap(),
                config,
                Some(source),
            );

            // nothing announced yet, the address is checked anyway
            sleep(ADDRESS_CHECK_INTERVAL + Duration::from_millis(200)).await;
            assert!(lookups.load(std::sync::atomic::Ordering::Relaxed) >= 2);

            // announcing without an address sends nothing
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd).await.unwrap();
            assert!(recv_sap(&peer, Duration::from_millis(300)).await.is_none());

            *address.lock().unwrap() = Some(Ipv4Addr::LOCALHOST);
            let first = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();
            assert_eq!(first.originating_source, LOCALHOST);
        })
        .await;
    }

    /// The group is joined again with growing intervals until an announcement from another host arrives.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn multicast_group_is_joined_again_until_announcements_arrive() {
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let multicast_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(DEFAULT_MULTICAST_ADDRESS)),
            socket.local_addr().unwrap().port(),
        );
        let mut source = InterfaceSource::new(
            "test".to_owned(),
            Box::new(|| Some(Ipv4Addr::LOCALHOST)),
            Some(Ipv4Addr::LOCALHOST),
        );
        let start = Instant::now();
        assert_eq!(source.next_rejoin, Some(start + MIN_REJOIN_INTERVAL));

        // not due yet
        source.rejoin_if_due(&socket, &multicast_addr);
        assert_eq!(source.next_rejoin, Some(start + MIN_REJOIN_INTERVAL));

        sleep(MIN_REJOIN_INTERVAL).await;
        source.rejoin_if_due(&socket, &multicast_addr);
        let now = Instant::now();
        assert_eq!(source.next_rejoin, Some(now + 2 * MIN_REJOIN_INTERVAL));

        // own announcements come back through the loopback, they do not count
        source.received_from(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(source.next_rejoin.is_some());

        source.received_from(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)));
        assert_eq!(source.next_rejoin, None);
        sleep(MAX_REJOIN_INTERVAL).await;
        source.rejoin_if_due(&socket, &multicast_addr);
        assert_eq!(source.next_rejoin, None);
    }

    /// The interval between joins grows up to its maximum.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn multicast_group_is_joined_again_at_most_every_rejoin_interval() {
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let multicast_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(DEFAULT_MULTICAST_ADDRESS)),
            socket.local_addr().unwrap().port(),
        );
        let mut source = InterfaceSource::new(
            "test".to_owned(),
            Box::new(|| Some(Ipv4Addr::LOCALHOST)),
            Some(Ipv4Addr::LOCALHOST),
        );
        for _ in 0..10 {
            sleep(MAX_REJOIN_INTERVAL).await;
            source.rejoin_if_due(&socket, &multicast_addr);
        }
        assert_eq!(source.rejoin_interval, MAX_REJOIN_INTERVAL);
    }

    /// SAP started on an interface without an address discovers sessions once it has one.
    #[tokio::test(flavor = "current_thread")]
    async fn sessions_are_discovered_once_the_interface_has_an_address() {
        run_test(async move {
            let group = Ipv4Addr::from(DEFAULT_MULTICAST_ADDRESS);
            // bound like the socket of `create_socket`, on a free port
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_reuse_address(true).unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
                .bind(&SockAddr::from(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    0,
                )))
                .unwrap();
            let socket = UdpSocket::from_std(socket.into()).unwrap();
            let multicast_addr =
                SocketAddr::new(IpAddr::V4(group), socket.local_addr().unwrap().port());

            let address = std::sync::Arc::new(std::sync::Mutex::new(None));
            let lookup_address = address.clone();
            let source = InterfaceSource::new(
                "test".to_owned(),
                Box::new(move || *lookup_address.lock().unwrap()),
                None,
            );
            let (_sap, mut events) = Sap::start(
                socket,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                multicast_addr,
                SapConfig::default(),
                Some(source),
            );

            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            SockRef::from(&peer)
                .set_multicast_if_v4(&Ipv4Addr::LOCALHOST)
                .unwrap();
            SockRef::from(&peer).set_multicast_loop_v4(true).unwrap();
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            let packet = encode_sap(&SessionAnnouncement::new(sd, LOCALHOST)).unwrap();

            *address.lock().unwrap() = Some(Ipv4Addr::LOCALHOST);
            sleep(ADDRESS_CHECK_INTERVAL + Duration::from_millis(200)).await;

            peer.send_to(&packet, multicast_addr).await.unwrap();
            let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
                .await
                .expect("session discovered");
            assert!(matches!(event, Some(Event::SessionFound(_))));
        })
        .await;
    }

    /// An interface that does not exist is rejected; one without an address is waited for.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "current_thread")]
    async fn sap_needs_an_existing_interface() {
        assert!(matches!(
            Sap::new("no-such-if0", SapConfig::default()).await,
            Err(Error::NoIpAddress(_))
        ));
        assert!(!interface_exists("../lo"));
        assert!(interface_exists("lo"));
    }

    /// Requests to a SAP instance that has stopped fail with `ShuttingDown`.
    #[tokio::test(flavor = "current_thread")]
    async fn requests_after_shutdown_fail_with_shutting_down() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (sap, _events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());

            sap.shutdown().await;

            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            let results = [
                sap.announce_session(sd).await,
                sap.delete_session(1).await,
                sap.delete_all_sessions().await,
            ];
            for result in results {
                assert!(matches!(result, Err(Error::ShuttingDown)), "{result:?}");
            }
        })
        .await;
    }

    /// `shutdown` returns only once all deletions have been sent, and ends the events.
    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_waits_until_deletions_are_sent() {
        run_test(async move {
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            let (sap, mut events) =
                start_sap(socket, peer.local_addr().unwrap(), SapConfig::default());
            let sd = SessionDescription::unmarshal(&mut Cursor::new(MINIMAL_SDP)).unwrap();
            sap.announce_session(sd).await.unwrap();
            let announcement = recv_sap(&peer, Duration::from_secs(1)).await.unwrap();

            // waiting on a clone must complete when another clone shuts down
            let other = sap.clone();
            let stopped = tokio::spawn(async move { other.stopped().await });

            sap.shutdown().await;

            // already sent, so it must be there without waiting
            let deletion = recv_sap(&peer, Duration::from_millis(10))
                .await
                .expect("shutdown returned before the deletion was sent");
            assert!(deletion.deletion);
            assert_eq!(deletion.msg_id_hash, announcement.msg_id_hash);

            assert!(events.recv().await.is_none());
            stopped.await.unwrap();

            // shutting down again returns immediately
            sap.shutdown().await;
        })
        .await;
    }

    #[test]
    fn unsupported_version_is_rejected() {
        let mut packet = vec![0b0100_0000, 0, 0x12, 0x34, 10, 0, 1, 2];
        packet.extend_from_slice(MINIMAL_SDP.as_bytes());

        assert!(matches!(
            decode_sap(&packet),
            Err(Error::UnsupportedVersion(2))
        ));
    }
}
