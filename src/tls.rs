use std::future::Future;
use std::io;
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// Serves an Axum [`Router`] over native TLS 1.3/1.2 (supporting both HTTPS and
/// `wss://` WebSocket upgrades) with graceful shutdown.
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
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let (stream, remote_addr) = tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to accept TCP connection");
                        continue;
                    }
                }
            }
        };

        let acceptor = acceptor.clone();
        let service = app.clone();

        tokio::spawn(async move {
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(err) => {
                    tracing::debug!(peer = %remote_addr, error = %err, "TLS handshake failed");
                    return;
                }
            };

            let io = TokioIo::new(tls_stream);
            let hyper_service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                let mut svc = service.clone();
                async move { svc.call(request).await }
            });

            let builder = HyperBuilder::new(TokioExecutor::new());
            if let Err(err) = builder
                .serve_connection_with_upgrades(io, hyper_service)
                .await
            {
                tracing::debug!(peer = %remote_addr, error = %err, "HTTPS connection ended with error");
            }
        });
    }

    Ok(())
}
