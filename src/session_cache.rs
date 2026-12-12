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

//! Tracks the sessions announced by others, so that events are only emitted when
//! something changes, and sessions that are no longer announced time out.

use crate::{Event, SapConfig, SessionAnnouncement};
use sdp::description::session::Origin;
use std::{collections::HashMap, net::IpAddr, time::Duration};
use tokio::time::Instant;

/// Shorter gaps between two announcements are not taken as the announcement interval,
/// e.g. packets that arrive twice.
const MIN_OBSERVED_INTERVAL: Duration = Duration::from_secs(1);

/// A session is identified by its originating source and message id hash (RFC 2974).
type SessionKey = (IpAddr, u16);

struct KnownSession {
    announcement: SessionAnnouncement,
    last_seen: Instant,
    /// the longest observed gap between two announcements, robust against jitter and duplicates
    max_interval: Option<Duration>,
    /// a deletion was received but could not be delivered yet
    deleted: bool,
}

impl KnownSession {
    fn lost_event(&self) -> Event {
        let mut announcement = self.announcement.clone();
        announcement.deletion = true;
        Event::SessionLost(announcement)
    }
}

/// The cache is only updated once the event a change causes has been delivered,
/// so it always reflects what the consumer has been told: an event that could not be
/// delivered is retried with the next announcement or expiry check.
pub(crate) struct SessionCache {
    sessions: HashMap<SessionKey, KnownSession>,
    timeout_intervals: u32,
    min_timeout: Duration,
    initial_timeout: Duration,
}

impl SessionCache {
    pub(crate) fn new(config: &SapConfig) -> Self {
        Self {
            sessions: HashMap::new(),
            timeout_intervals: config.session_timeout_intervals,
            min_timeout: config.min_session_timeout,
            initial_timeout: config.initial_session_timeout,
        }
    }

    /// Processes a received announcement. `deliver` is called with the event it causes,
    /// if any, and must return whether it was delivered.
    pub(crate) fn receive(
        &mut self,
        announcement: SessionAnnouncement,
        now: Instant,
        deliver: impl FnOnce(Event) -> bool,
    ) {
        let key = (announcement.originating_source, announcement.msg_id_hash);

        if announcement.deletion {
            if let Some(known) = self.sessions.get_mut(&key) {
                if deliver(known.lost_event()) {
                    self.sessions.remove(&key);
                } else {
                    // retry at the next expiry check
                    known.deleted = true;
                }
            }
            return;
        }

        if let Some(known) = self.sessions.get_mut(&key) {
            let interval = now.saturating_duration_since(known.last_seen);
            if interval >= MIN_OBSERVED_INTERVAL {
                known.max_interval = Some(known.max_interval.map_or(interval, |i| i.max(interval)));
            }
            known.last_seen = now;
            // announced again: the consumer was never told about the deletion, so it is void
            known.deleted = false;
            return;
        }

        // a new hash for a session that is already known from the same source means the
        // sender has modified it
        let replaced = self
            .sessions
            .iter()
            .find(|((source, _), known)| {
                *source == announcement.originating_source
                    && same_session(&known.announcement.sdp.origin, &announcement.sdp.origin)
            })
            .map(|(key, _)| *key);

        let event = match replaced.and_then(|key| self.sessions.get(&key)) {
            Some(known) => Event::SessionUpdated {
                previous: Box::new(known.announcement.clone()),
                current: Box::new(announcement.clone()),
            },
            None => Event::SessionFound(announcement.clone()),
        };

        if deliver(event) {
            if let Some(replaced) = replaced {
                self.sessions.remove(&replaced);
            }
            self.sessions.insert(
                key,
                KnownSession {
                    announcement,
                    last_seen: now,
                    max_interval: None,
                    deleted: false,
                },
            );
        }
    }

    /// Reports and forgets all sessions that have not been announced for too long.
    pub(crate) fn expire(&mut self, now: Instant, mut deliver: impl FnMut(Event) -> bool) {
        let expired: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter(|(_, known)| self.expires_at(known) <= now)
            .map(|(key, _)| *key)
            .collect();

        for key in expired {
            if let Some(known) = self.sessions.get(&key)
                && deliver(known.lost_event())
            {
                self.sessions.remove(&key);
            }
        }
    }
}

impl SessionCache {
    fn expires_at(&self, known: &KnownSession) -> Instant {
        if known.deleted {
            return known.last_seen;
        }
        let timeout = match known.max_interval {
            Some(interval) => (interval * self.timeout_intervals).max(self.min_timeout),
            None => self.initial_timeout,
        };
        known.last_seen + timeout
    }
}

/// Whether two origins identify the same session, possibly in different versions (RFC 4566).
fn same_session(a: &Origin, b: &Origin) -> bool {
    a.username == b.username
        && a.session_id == b.session_id
        && a.network_type == b.network_type
        && a.address_type == b.address_type
        && a.unicast_address == b.unicast_address
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use sdp::SessionDescription;
    use std::io::Cursor;

    fn announcement(hash: u16, session_id: u64, version: u64) -> SessionAnnouncement {
        let sdp = format!("v=0\r\no=- {session_id} {version} IN IP4 10.0.1.2\r\ns=x\r\nt=0 0\r\n");
        let sdp = SessionDescription::unmarshal(&mut Cursor::new(sdp)).unwrap();
        let mut sa = SessionAnnouncement::new(sdp, "10.0.1.2".parse().unwrap());
        sa.msg_id_hash = hash;
        sa
    }

    fn deletion(hash: u16) -> SessionAnnouncement {
        let mut sa = announcement(hash, 1, 1);
        sa.deletion = true;
        sa
    }

    /// A delivered event, reduced to the hashes involved.
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Seen {
        Found(u16),
        Lost(u16),
        Updated(u16, u16),
    }
    use Seen::{Found, Lost, Updated};

    #[derive(Default)]
    struct Consumer {
        events: Vec<Seen>,
        accept: bool,
    }

    impl Consumer {
        fn accepting() -> Self {
            Self {
                events: Vec::new(),
                accept: true,
            }
        }

        fn deliver(&mut self, event: Event) -> bool {
            if self.accept {
                self.events.push(match event {
                    Event::SessionFound(sa) => Found(sa.msg_id_hash),
                    Event::SessionLost(sa) => {
                        assert!(sa.deletion);
                        Lost(sa.msg_id_hash)
                    }
                    Event::SessionUpdated { previous, current } => {
                        assert!(!previous.deletion && !current.deletion);
                        Updated(previous.msg_id_hash, current.msg_id_hash)
                    }
                });
            }
            self.accept
        }

        fn take(&mut self) -> Vec<Seen> {
            std::mem::take(&mut self.events)
        }
    }

    #[test]
    fn repeated_announcement_is_reported_once() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();

        for i in 0..3 {
            cache.receive(
                announcement(1, 1, 1),
                t0 + Duration::from_secs(5 * i),
                |e| consumer.deliver(e),
            );
        }

        assert_eq!(consumer.take(), [Found(1)]);
    }

    #[test]
    fn deletion_of_known_session_is_reported() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        cache.receive(deletion(1), t0, |e| consumer.deliver(e));
        cache.receive(deletion(1), t0, |e| consumer.deliver(e));

        assert_eq!(consumer.take(), [Found(1), Lost(1)]);
    }

    #[test]
    fn deletion_of_unknown_session_is_ignored() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();

        cache.receive(deletion(1), Instant::now(), |e| consumer.deliver(e));

        assert!(consumer.take().is_empty());
    }

    #[test]
    fn session_announced_once_times_out_after_an_hour() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        consumer.take();

        cache.expire(t0 + Duration::from_secs(3599), |e| consumer.deliver(e));
        assert!(consumer.take().is_empty());

        cache.expire(t0 + Duration::from_secs(3600), |e| consumer.deliver(e));
        assert_eq!(consumer.take(), [Lost(1)]);
    }

    #[test]
    fn session_times_out_after_ten_intervals() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();
        let last = t0 + Duration::from_secs(30);

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        cache.receive(announcement(1, 1, 1), last, |e| consumer.deliver(e));
        consumer.take();

        cache.expire(last + Duration::from_secs(299), |e| consumer.deliver(e));
        assert!(consumer.take().is_empty());

        cache.expire(last + Duration::from_secs(300), |e| consumer.deliver(e));
        assert_eq!(consumer.take(), [Lost(1)]);
    }

    #[test]
    fn short_intervals_time_out_after_a_minute() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();
        let last = t0 + Duration::from_secs(1);

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        cache.receive(announcement(1, 1, 1), last, |e| consumer.deliver(e));
        consumer.take();

        cache.expire(last + Duration::from_secs(59), |e| consumer.deliver(e));
        assert!(consumer.take().is_empty());

        cache.expire(last + Duration::from_secs(60), |e| consumer.deliver(e));
        assert_eq!(consumer.take(), [Lost(1)]);
    }

    #[test]
    fn duplicate_packets_do_not_shorten_the_timeout() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();
        let last = t0 + Duration::from_secs(300);

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        cache.receive(announcement(1, 1, 1), last, |e| consumer.deliver(e));
        cache.receive(announcement(1, 1, 1), last, |e| consumer.deliver(e));
        consumer.take();

        cache.expire(last + Duration::from_secs(2999), |e| consumer.deliver(e));
        assert!(consumer.take().is_empty());
    }

    #[test]
    fn modified_session_is_reported_as_updated() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        cache.receive(announcement(2, 1, 2), t0, |e| consumer.deliver(e));
        // a different session from the same source is not a modification
        cache.receive(announcement(3, 2, 1), t0, |e| consumer.deliver(e));

        assert_eq!(consumer.take(), [Found(1), Updated(1, 2), Found(3)]);

        // the old version is gone, so it does not time out later
        cache.expire(t0 + Duration::from_secs(3600), |e| consumer.deliver(e));
        let mut expired = consumer.take();
        expired.sort();
        assert_eq!(expired, [Lost(2), Lost(3)]);
    }

    #[test]
    fn undelivered_found_event_is_retried_with_next_announcement() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::default();
        let t0 = Instant::now();

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        consumer.accept = true;
        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));

        assert_eq!(consumer.take(), [Found(1)]);
    }

    #[test]
    fn undelivered_lost_event_is_retried_at_next_expiry_check() {
        let mut cache = SessionCache::new(&SapConfig::default());
        let mut consumer = Consumer::accepting();
        let t0 = Instant::now();

        cache.receive(announcement(1, 1, 1), t0, |e| consumer.deliver(e));
        consumer.take();

        consumer.accept = false;
        cache.receive(deletion(1), t0, |e| consumer.deliver(e));
        cache.expire(t0 + Duration::from_secs(1), |e| consumer.deliver(e));
        consumer.accept = true;
        cache.expire(t0 + Duration::from_secs(2), |e| consumer.deliver(e));
        assert_eq!(consumer.take(), [Lost(1)]);

        cache.expire(t0 + Duration::from_secs(3600), |e| consumer.deliver(e));
        assert!(consumer.take().is_empty());
    }
}
