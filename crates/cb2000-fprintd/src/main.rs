//! `cb2000-fprintd`: Security-hardened Rust `net.reactivated.Fprint` D-Bus daemon
//! for CanvasBio CB2000 (Samsung Galaxy Book5 360) on Linux (KDE / GNOME / PAM).

mod dbus;
mod fingers;
mod polkit;
mod rate_limit;
mod store;

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use futures_lite::StreamExt;
use tracing::{error, info, warn};
use zbus::fdo::DBusProxy;
use zbus::Connection;

use crate::dbus::{register_interfaces, DaemonState, BUS_NAME};

#[derive(Parser)]
#[command(
    name = "cb2000-fprintd",
    about = "Memory-safe Rust net.reactivated.Fprint D-Bus daemon for CanvasBio CB2000"
)]
struct Args {
    /// Directory for root-owned enrollment binding store (0700).
    #[arg(long, default_value = "/var/lib/cb2000-fprintd")]
    state_dir: PathBuf,

    /// Optional directory containing DER-encoded trusted CA certificates (.der/.crt) for Model Cert verification.
    #[arg(long)]
    trusted_ca_dir: Option<PathBuf>,

    /// Disable Trust-On-First-Use (TOFU) pinning of the sensor's Model Certificate SHA-256.
    #[arg(long, default_value_t = false)]
    no_tofu_pin: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let trusted_cas = load_trusted_cas(args.trusted_ca_dir.as_deref())?;

    let state = Arc::new(
        DaemonState::new(args.state_dir, !args.no_tofu_pin, trusted_cas)
            .context("Failed to initialize cb2000-fprintd state store")?,
    );

    info!(
        state_dir = %state.state_dir().display(),
        tofu_pinning = !args.no_tofu_pin,
        "Starting cb2000-fprintd"
    );

    let conn = Connection::system()
        .await
        .context("Failed to connect to the D-Bus system bus")?;

    register_interfaces(conn.object_server(), state.clone(), conn.clone())
        .await
        .context("Failed to register net.reactivated.Fprint interfaces")?;

    if let Err(e) = state.probe_on_startup().await {
        warn!(error = %e, "Initial CB2000 probe deferred until first client request");
    }

    // Subscribe to NameOwnerChanged BEFORE claiming BUS_NAME so fast D-Bus-activated
    // clients cannot disconnect before the match rule is installed.
    let dbus_proxy = DBusProxy::new(&conn)
        .await
        .context("Failed to create org.freedesktop.DBus proxy")?;
    let owner_stream = dbus_proxy
        .receive_name_owner_changed()
        .await
        .context("Failed to subscribe to NameOwnerChanged")?;
    let monitor_state = state.clone();
    let monitor_conn = conn.clone();
    tokio::spawn(async move {
        monitor_name_owner_changes(owner_stream, monitor_conn, monitor_state).await;
    });

    conn.request_name(BUS_NAME)
        .await
        .context("Failed to claim D-Bus name net.reactivated.Fprint (is upstream fprintd running?)")?;

    info!(bus_name = BUS_NAME, "Serving net.reactivated.Fprint on system bus");

    // Wait cleanly for SIGINT or SIGTERM.
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received SIGINT; shutting down cb2000-fprintd");
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM; shutting down cb2000-fprintd");
        }
    }

    Ok(())
}

async fn monitor_name_owner_changes(
    mut stream: zbus::fdo::NameOwnerChangedStream,
    conn: Connection,
    state: Arc<DaemonState>,
) {
    while let Some(signal) = stream.next().await {
        if let Ok(args) = signal.args() {
            if args.new_owner().is_none() {
                if let Some(old) = args.old_owner().as_ref() {
                    state.handle_bus_name_lost(old.as_str(), &conn).await;
                }
            }
        }
    }
    error!("NameOwnerChanged monitor stream ended unexpectedly");
}

fn load_trusted_cas(dir: Option<&std::path::Path>) -> Result<Vec<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let Some(dir) = dir else {
        return Ok(Vec::new());
    };
    let dir_meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("Trusted CA directory {} is unavailable", dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        anyhow::bail!(
            "Trusted CA path {} must be a real directory (not a symlink)",
            dir.display()
        );
    }

    let mut certs = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("Failed to read trusted CA directory {}", dir.display()))?
    {
        let path = entry?.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("Refusing symlink inside trusted CA directory: {}", path.display());
        }
        if meta.is_file() {
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(crate::store::O_NOFOLLOW)
                .open(&path)?;
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)?;
            certs.push(buf);
        }
    }
    if certs.is_empty() {
        anyhow::bail!(
            "Trusted CA directory {} contains no certificate files",
            dir.display()
        );
    }
    info!(count = certs.len(), dir = %dir.display(), "Loaded trusted issuing CA certificates");
    Ok(certs)
}
