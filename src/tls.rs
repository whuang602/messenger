use std::future::Future;
use std::io;
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use hyper::server::conn::http1::Builder as Http1Builder;
use hyper_util::rt::TokioIo;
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

            if let Err(err) = Http1Builder::new()
                .serve_connection(io, hyper_service)
                .with_upgrades()
                .await
            {
                tracing::debug!(peer = %remote_addr, error = %err, "HTTPS connection ended with error");
            }
        });
    }

    Ok(())
}
