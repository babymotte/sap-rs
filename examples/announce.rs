//! Announces the session description in `examples/test.sdp` until interrupted.
//!
//! Usage: `cargo run --example announce -- <interface>`, run from the repository root.

use miette::{IntoDiagnostic, Result};
use sap_rs::{Sap, SapConfig};
use sdp::SessionDescription;
use std::io::{self, Cursor};
use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let iface_name = std::env::args()
        .nth(1)
        .expect("specify interface name as first argument");

    let sdp = tokio::fs::read_to_string("./examples/test.sdp")
        .await
        .into_diagnostic()?;

    let (sap, _events) = Sap::new(&iface_name, SapConfig::default()).await?;

    let sd = SessionDescription::unmarshal(&mut Cursor::new(sdp)).into_diagnostic()?;
    sap.announce_session(sd).await?;

    // announce until Ctrl+C, then send the deletion before exiting
    tokio::signal::ctrl_c().await.into_diagnostic()?;
    sap.shutdown().await;

    Ok(())
}
