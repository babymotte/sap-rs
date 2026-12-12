//! Publishes all sessions discovered via SAP to a Worterbuch server, under `discovery/sap`.
//!
//! Usage: `cargo run --example sap-browser -- <interface>`

use miette::{IntoDiagnostic, Result};
use sap_rs::{Event, Sap, SapConfig};
use std::{io, time::Duration};
use tokio::select;
use tosub::Subsystem;
use tracing::{debug, warn};
use tracing_subscriber::EnvFilter;
use worterbuch_client::{connect_with_default_config, topic};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let iface_name = std::env::args()
        .nth(1)
        .expect("specify interface name as first argument");

    let _ = tosub::build_root("sap-browser")
        .catch_signals()
        .with_timeout(Duration::from_secs(1))
        .start(|s| run(s, iface_name))
        .await?;

    Ok(())
}

async fn run(subsys: Subsystem, iface_name: String) -> Result<()> {
    let (wb, mut on_wb_disconnect, _) = connect_with_default_config().await.into_diagnostic()?;

    wb.set_client_name("SAP browser").await.ok();
    wb.set_grave_goods(&["discovery/sap/#"])
        .await
        .into_diagnostic()?;

    let (_sap, mut events) = Sap::new(&subsys, iface_name, SapConfig::default())
        .await
        .into_diagnostic()?;

    loop {
        select! {
            _ = &mut on_wb_disconnect => {
                warn!("wb connection closed");
                break
            },
            recv = events.recv() => match recv {
                Some(msg) => {
                    match msg {
                        Event::SessionFound(sa) => {
                            let key = topic!("discovery/sap", sa.originating_source.to_string(), sa.msg_id_hash);
                            let sdp = sa.sdp.marshal();
                            debug!("SDP {} was announced by {}:\n{}", sa.msg_id_hash, sa.originating_source, sdp);
                            wb.set(key, sdp).await.into_diagnostic()?;
                        },
                        Event::SessionLost(sa) => {
                            let key = topic!("discovery/sap", sa.originating_source.to_string(), sa.msg_id_hash);
                            debug!("SDP {} was deleted by {}.", sa.msg_id_hash, sa.originating_source);
                            wb.delete::<String>(key).await.into_diagnostic()?;
                        },
                        Event::SessionUpdated { previous, current } => {
                            let previous_key = topic!("discovery/sap", previous.originating_source.to_string(), previous.msg_id_hash);
                            let key = topic!("discovery/sap", current.originating_source.to_string(), current.msg_id_hash);
                            let sdp = current.sdp.marshal();
                            debug!("SDP {} was updated to {} by {}:\n{}", previous.msg_id_hash, current.msg_id_hash, current.originating_source, sdp);
                            wb.delete::<String>(previous_key).await.into_diagnostic()?;
                            wb.set(key, sdp).await.into_diagnostic()?;
                        },
                    }
                },
                None => break,
            },
            _ = subsys.shutdown_requested() => break,
        }
    }

    Ok(())
}
