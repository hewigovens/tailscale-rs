//! Logic for connecting to a derp server.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinSet,
};
use ts_tls_util::ServerName;

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig};

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

/// Type-erased async stream returned by a custom TCP dialer.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Async dial callback `(host, port) -> io::Result<Box<dyn AsyncStream>>`.
pub type CustomTcpDialFn = Arc<
    dyn Fn(String, u16) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncStream>>> + Send>>
        + Send
        + Sync,
>;

static CUSTOM_TCP_DIALER: RwLock<Option<CustomTcpDialFn>> = RwLock::new(None);

/// Configure an optional process-wide custom TCP dialer for DERP TLS connections.
pub fn set_custom_tcp_dialer(dialer: Option<CustomTcpDialFn>) {
    if let Ok(mut guard) = CUSTOM_TCP_DIALER.write() {
        *guard = dialer;
    }
}

fn custom_tcp_dialer() -> Option<CustomTcpDialFn> {
    CUSTOM_TCP_DIALER.read().ok().and_then(|g| g.clone())
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (they are tried serially in the order presented).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Currently, self-signed server certs are unsupported, so servers with that configuration
/// are filtered out of the server set.
pub async fn dial_region_tls<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        SocketAddr,
    )>,
    Error,
> {
    let (conn, server, remote_addr): (Box<dyn AsyncStream>, &'c ServerConnInfo, SocketAddr) =
        if let Some(dial_fn) = custom_tcp_dialer() {
            let mut dialed = None;
            for server in servers {
                if server.stun_only {
                    continue;
                }
                if matches!(
                    server.tls_validation_config,
                    TlsValidationConfig::SelfSigned { .. }
                ) {
                    continue;
                }
                match dial_fn(server.hostname.clone(), server.https_port).await {
                    Ok(stream) => {
                        let remote_ip = match (server.ipv4, server.ipv6) {
                            (IpUsage::FixedAddr(v4), _) => IpAddr::V4(v4),
                            (_, IpUsage::FixedAddr(v6)) => IpAddr::V6(v6),
                            _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
                        };
                        dialed = Some((stream, server, SocketAddr::new(remote_ip, server.https_port)));
                        break;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, %server.hostname, "custom tcp dial to derp failed");
                        continue;
                    }
                }
            }
            let Some(res) = dialed else {
                return Ok(None);
            };
            res
        } else {
            let Some((tcp, server)) = dial_region_tcp(servers).await else {
                return Ok(None);
            };
            let remote_addr = tcp.peer_addr()?;
            (Box::new(tcp), server, remote_addr)
        };

    let tls_conn = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            ts_tls_util::connect(
                ServerName::try_from(common_name.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp common name");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(
                ServerName::try_from(server.hostname.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp hostname");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        TlsValidationConfig::SelfSigned { .. } => {
            // These should be filtered out in `dial_region_tcp`, so we want this to panic.
            unimplemented!("self-signed derp server certs are currently unsupported");
        }
    };

    Ok(Some((tls_conn, server, remote_addr)))
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// The servers are attempted serially; both IPv4 and IPv6 connections are concurrently
/// attempted for each server (if respectively enabled in the [`ServerConnInfo`]).
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
/// As a temporary measure, a self-signed TLS certificate configuration also causes server
/// disablement, as this is unsupported.
pub async fn dial_region_tcp<'c>(
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Option<(TcpStream, &'c ServerConnInfo)> {
    for server in servers {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }

        // TODO(npry): self-signed certs
        if matches!(
            server.tls_validation_config,
            TlsValidationConfig::SelfSigned { .. }
        ) {
            tracing::warn!(
                %server.hostname,
                "self-signed derp server certs are currently unsupported, skipping server",
            );
            continue;
        }

        // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.

        match dial_server(server).await {
            Ok(Some(conn)) => {
                tracing::trace!(
                    remote_addr = %conn.peer_addr().unwrap_or((core::net::Ipv4Addr::UNSPECIFIED, 0).into()),
                    %server.hostname,
                    "derp tcp dial ok",
                );
                return Some((conn, server));
            }
            Ok(None) => {
                continue;
            }
            Err(e) => {
                tracing::error!(error = %e, %server.hostname, "failed tcp dialing server");
                continue;
            }
        }
    }

    None
}

/// Attempt a TCP connection to a single server.
///
/// IPv4 and IPv6 connections are raced concurrently: the first one to establish wins and is
/// used.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(server: &ServerConnInfo) -> Result<Option<TcpStream>, Error> {
    let mut js = JoinSet::new();

    // TODO(npry): respect ipv6 preference. The go client just adds a flat 200ms sleep to
    //  the ipv4 sample in this case.

    js.spawn(dial_by_ipusage(
        server.ipv4,
        server.hostname.clone(),
        server.https_port,
    ));
    js.spawn(dial_by_ipusage(
        server.ipv6,
        server.hostname.clone(),
        server.https_port,
    ));

    let mut last_error = None;

    while let Some(task) = js.join_next().await {
        // A JoinError is either a cancellation (not the case by inspection) or a task panic.
        // Hence, this unwrap just forwards the inner panic, which is the behavior we want here.
        match task.unwrap() {
            Ok(Some(stream)) => return Ok(Some(stream)),
            Ok(None) => {
                continue;
            }
            Err(e) => {
                last_error = Some(e);
                continue;
            }
        }
    }

    if let Some(e) = last_error {
        Err(e.into())
    } else {
        Ok(None)
    }
}

#[tracing::instrument(skip_all, level = "trace")]
async fn dial_by_ipusage(
    ip: IpUsage<impl Into<IpAddr>>,
    hostname: String,
    port: u16,
) -> io::Result<Option<TcpStream>> {
    match ip {
        IpUsage::Disable => Ok(None),
        IpUsage::FixedAddr(ip) => {
            let ip = ip.into();

            TcpStream::connect((ip, port)).await.map(Some)
        }
        IpUsage::UseDns => TcpStream::connect((hostname, port)).await.map(Some),
    }
}
