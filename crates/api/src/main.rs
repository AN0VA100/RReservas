//! Binario HTTP y workers en segundo plano.

use std::{net::SocketAddr, process::ExitCode};

use api::{Zones, config::Config, router, workers};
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
    let app =
        router(config.state, Zones::default()).into_make_service_with_connect_info::<SocketAddr>();
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;
    worker.abort();
    projector.abort();
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(kind = %error.kind(), "el servidor terminó con error");
            ExitCode::FAILURE
        }
    }
}
