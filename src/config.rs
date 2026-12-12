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

use crate::error::{Error, SapResult};
use std::{hash::BuildHasher, time::Duration};

/// Configuration of a [`Sap`](crate::Sap) instance.
///
/// The defaults are tuned for AES67 stream discovery, which expects sessions to show up
/// and disappear within seconds to minutes. They are considerably more aggressive than
/// the bandwidth-based intervals and one-hour timeouts of RFC 2974.
#[derive(Debug, Clone)]
pub struct SapConfig {
    /// Average time between two announcements of the same session. Default: 5 s.
    pub announcement_interval: Duration,
    /// Random variation of each announcement interval, as a fraction of it: with 1/3, each
    /// interval is picked uniformly between 2/3 and 4/3 of `announcement_interval`. This
    /// keeps senders that started at the same time from announcing in lockstep.
    /// Must be at least 0 and less than 1. Default: 1/3, as in RFC 2974.
    pub announcement_jitter: f64,
    /// A session announced by others is considered lost after this many of its
    /// announcement intervals without an announcement. Must be at least 1. Default: 10, as
    /// in RFC 2974.
    pub session_timeout_intervals: u32,
    /// Lower bound for the timeout of a session whose announcement interval is known.
    /// Default: 60 s. RFC 2974 uses one hour.
    pub min_session_timeout: Duration,
    /// Timeout of a session that has been announced only once, so its announcement
    /// interval is not known yet. Default: one hour, as in RFC 2974.
    pub initial_session_timeout: Duration,
}

impl Default for SapConfig {
    fn default() -> Self {
        Self {
            announcement_interval: Duration::from_secs(5),
            announcement_jitter: 1.0 / 3.0,
            session_timeout_intervals: 10,
            min_session_timeout: Duration::from_secs(60),
            initial_session_timeout: Duration::from_secs(3600),
        }
    }
}

impl SapConfig {
    pub(crate) fn validate(&self) -> SapResult<()> {
        if self.announcement_interval.is_zero() {
            return Err(Error::InvalidConfig(
                "announcement_interval must be greater than zero",
            ));
        }
        if !(0.0..1.0).contains(&self.announcement_jitter) {
            return Err(Error::InvalidConfig(
                "announcement_jitter must be at least 0 and less than 1",
            ));
        }
        if self.session_timeout_intervals == 0 {
            return Err(Error::InvalidConfig(
                "session_timeout_intervals must be at least 1",
            ));
        }
        Ok(())
    }
}

/// Picks the time until the next announcement.
pub(crate) fn jittered_interval(interval: Duration, jitter: f64) -> Duration {
    interval.mul_f64(1.0 + jitter * (2.0 * random_fraction() - 1.0))
}

/// A random number in [0, 1). Not cryptographically secure, but good enough to spread out
/// announcements: each `RandomState` hashes with different random keys.
fn random_fraction() -> f64 {
    let random = std::collections::hash_map::RandomState::new().hash_one(());
    // the upper 53 bits fit an f64's mantissa exactly
    (random >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        assert!(SapConfig::default().validate().is_ok());
    }

    #[test]
    fn invalid_configs_are_rejected() {
        let invalid = [
            SapConfig {
                announcement_interval: Duration::ZERO,
                ..Default::default()
            },
            SapConfig {
                announcement_jitter: 1.0,
                ..Default::default()
            },
            SapConfig {
                announcement_jitter: -0.1,
                ..Default::default()
            },
            SapConfig {
                announcement_jitter: f64::NAN,
                ..Default::default()
            },
            SapConfig {
                session_timeout_intervals: 0,
                ..Default::default()
            },
        ];

        for config in invalid {
            assert!(
                matches!(config.validate(), Err(Error::InvalidConfig(_))),
                "{config:?}"
            );
        }
    }

    #[test]
    fn jittered_interval_stays_within_bounds_and_varies() {
        let interval = Duration::from_secs(3);
        let samples: Vec<Duration> = (0..1000)
            .map(|_| jittered_interval(interval, 1.0 / 3.0))
            .collect();

        assert!(
            samples
                .iter()
                .all(|d| (Duration::from_secs(2)..=Duration::from_secs(4)).contains(d))
        );
        // spread over the whole range, not clustered
        assert!(samples.iter().any(|d| *d < Duration::from_millis(2500)));
        assert!(samples.iter().any(|d| *d > Duration::from_millis(3500)));
    }

    #[test]
    fn zero_jitter_keeps_interval() {
        let interval = Duration::from_secs(5);
        assert_eq!(jittered_interval(interval, 0.0), interval);
    }
}
