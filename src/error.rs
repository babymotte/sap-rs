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

//! Errors returned by this crate.

use miette::Diagnostic;
use std::io;
use thiserror::Error;
use tokio::sync::{mpsc::error::SendError, oneshot::error::RecvError};

/// An error returned by this crate.
#[derive(Error, Debug, Diagnostic)]
pub enum Error {
    /// A network error.
    #[error("network io error: {0}")]
    IoError(#[from] io::Error),
    /// A received packet is too short or its payload cannot be split into payload type
    /// and session description. Contains the whole packet.
    #[error("malformed session announcement packet: {0:?}")]
    MalformedPacket(Vec<u8>),
    /// A received packet has a SAP version other than 1.
    #[error("unsupported SAP version: {0}")]
    UnsupportedVersion(u8),
    /// The authentication data to encode is not a multiple of 4 bytes long, or longer than
    /// 1020 bytes. Contains its length in bytes.
    #[error("invalid auth data length: {0} bytes (must be a multiple of 4 and at most 1020)")]
    InvalidAuthDataLength(usize),
    /// A received packet has a payload type other than `application/sdp`.
    #[error("unsupported payload type: {0}")]
    UnsupportedPayloadType(String),
    /// A received packet carries an invalid session description.
    #[error("sdp parse error: {0}")]
    SdpParseError(#[from] sdp::Error),
    /// A received packet uses a feature that is not supported: `"encryption"` or
    /// `"compression"`.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    /// The [`SapConfig`](crate::SapConfig) is invalid. Contains the reason.
    #[error("invalid configuration: {0}")]
    InvalidConfig(&'static str),
    /// SAP is shutting down or has stopped, so it cannot handle the request.
    #[error("SAP is shutting down")]
    ShuttingDown,
    /// The network interface does not exist. Contains the interface name. An interface without
    /// an address is waited for instead; outside Linux, a missing interface cannot be told apart
    /// from one without an address, so it is waited for as well.
    #[error("network interface not found: {0}")]
    NoIpAddress(String),
}

// SAP's internal channels only close when it stops.

impl<T> From<SendError<T>> for Error {
    fn from(_: SendError<T>) -> Self {
        Error::ShuttingDown
    }
}

impl From<RecvError> for Error {
    fn from(_: RecvError) -> Self {
        Error::ShuttingDown
    }
}

/// A `Result` with this crate's [`Error`](enum@Error).
pub type SapResult<T> = Result<T, Error>;
