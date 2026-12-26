use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// Maximum time allowed for a client to complete the TLS handshake (prevents Slowloris).
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum time allowed to receive HTTP request headers on a TLS connection.
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum concurrent TLS connections accepted by the server.
const MAX_CONCURRENT_TLS_CONNS: usize = 2048;
/// Backoff when `accept()` fails (e.g., transient `EMFILE`), avoiding 100% CPU spin.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);
/// Maximum time to wait for in-flight TLS connections to drain on graceful shutdown.
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Serves an Axum [`Router`] over native TLS 1.3/1.2 (supporting both HTTPS and
/// `wss://` WebSocket upgrades) with handshake/header timeouts, connection limits,
/// and bounded graceful shutdown draining.
pub async fn serve_tls<F>(
    listener: TcpListener,
    app: Router,
    tls_config: Arc<ServerConfig>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let acceptor = TlsAcceptor::from(tls_config);
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_CONNS));
    let mut active_conns = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        // Reap any finished connection tasks so JoinSet stays bounded.
        while active_conns.try_join_next().is_some() {}

        let (stream, remote_addr) = tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to accept TCP connection");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                }
            }
        };

        let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
            tracing::warn!(peer = %remote_addr, "TLS connection cap reached; dropping connection");
            drop(stream);
            continue;
        };

        let acceptor = acceptor.clone();
        let service = app.clone();

        active_conns.spawn(async move {
            let _permit = permit;
            let tls_stream = match tokio::time::timeout(
                TLS_HANDSHAKE_TIMEOUT,
                acceptor.accept(stream),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    tracing::debug!(peer = %remote_addr, error = %err, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(peer = %remote_addr, "TLS handshake timed out");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let hyper_service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                let mut svc = service.clone();
                async move { svc.call(request).await }
            });

            if let Err(err) = Http1Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                .serve_connection(io, hyper_service)
                .with_upgrades()
                .await
            {
                tracing::debug!(peer = %remote_addr, error = %err, "HTTPS connection ended with error");
            }
        });
    }

    if !active_conns.is_empty() {
        tracing::info!(
            active = active_conns.len(),
            "draining active TLS connections before shutdown"
        );
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
            while active_conns.join_next().await.is_some() {}
        })
        .await;
        active_conns.abort_all();
    }

    Ok(())
}
