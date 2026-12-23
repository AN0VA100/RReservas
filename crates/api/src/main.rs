//! Binario HTTP y workers en segundo plano.

use std::{net::SocketAddr, process::ExitCode};

use api::{Zones, config::Config, router, storage_server, workers};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .init();

    let config = match Config::from_env() {
        Ok(config) => config,
        Err(error) => {
            tracing::error!(%error, "configuración inválida");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(kind = %error.kind(), "no se pudo abrir el puerto");
            return ExitCode::FAILURE;
        }
    };
    // El proveedor local sirve sus archivos en otro puerto y host.
    let files = match config.storage_bind {
        None => None,
        Some(address) => match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => {
                let app =
                    storage_server::router(config.storage.clone(), config.allowed_origins.clone());
                Some(tokio::spawn(async move {
                    if let Err(error) = axum::serve(listener, app).await {
                        tracing::error!(kind = %error.kind(), "servidor de archivos");
                    }
                }))
            }
            Err(error) => {
                tracing::error!(kind = %error.kind(), "no se pudo abrir el puerto de archivos");
                return ExitCode::FAILURE;
            }
        },
    };
    tracing::info!(address = %config.bind, "escuchando");
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let worker = workers::spawn_hold_expiry(
        config.state.hold_expiry.clone(),
        config.hold_expiry_interval,
    );
    let projector = workers::spawn_availability(
        config.state.availability.clone(),
        config.availability_interval,
    );
    let jobs = workers::spawn_privacy_jobs(config.state.privacy.clone(), config.privacy_interval);
    let retention =
        workers::spawn_retention(config.state.privacy.clone(), config.retention_interval);
    let outbox = config.state.dispatcher().spawn(config.outbox_interval);
    let limiters = workers::spawn_limiter_cleanup(config.state.limiters.clone());
    let app =
        router(config.state, Zones::default()).into_make_service_with_connect_info::<SocketAddr>();
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    worker.abort();
    projector.abort();
    jobs.abort();
    retention.abort();
    outbox.abort();
    limiters.abort();
    if let Some(files) = files {
        files.abort();
    }
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(kind = %error.kind(), "el servidor terminó con error");
            ExitCode::FAILURE
        }
    }
}
