//! Binario HTTP y workers en segundo plano.

use std::{net::SocketAddr, process::ExitCode, time::Duration};

use api::{
    Zones,
    config::Config,
    router, storage_server,
    workers::{Intervals, Workers},
};
use infrastructure::db;
use tracing_subscriber::EnvFilter;

/// Menos que `TimeoutStopSec` de la unidad de systemd.
const WORKER_GRACE: Duration = Duration::from_secs(20);

/// SIGINT o SIGTERM.
async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = interrupt => {}
                _ = terminate.recv() => {}
            }
        }
        Err(_) => {
            let _ = interrupt.await;
        }
    }
}

/// Tareas de operación con la misma configuración del servicio.
async fn run_command(command: &str, config: &Config) -> ExitCode {
    match command {
        // Tras cambiar `KEK_BASE64`: vuelve a envolver cada DEK con la KEK vigente.
        "rewrap-keys" => match config.state.rewrap_keys().await {
            Ok(count) => {
                tracing::info!(count, "claves reenvueltas");
                ExitCode::SUCCESS
            }
            Err(error) => {
                tracing::error!(%error, "rewrap-keys falló");
                ExitCode::FAILURE
            }
        },
        _ => {
            tracing::error!("comando desconocido; disponible: rewrap-keys");
            ExitCode::FAILURE
        }
    }
}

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
    // Un `DATABASE_URL` con privilegios de más anularía RLS sin que nada lo delate.
    match db::check_runtime_role(&config.state.pool).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::error!("DATABASE_URL debe usar un rol sin SUPERUSER, BYPASSRLS ni tablas");
            return ExitCode::FAILURE;
        }
        Err(error) => {
            tracing::error!(code = %error.0, "base de datos");
            return ExitCode::FAILURE;
        }
    }
    if let Some(command) = std::env::args().nth(1) {
        return run_command(&command, &config).await;
    }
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
    let workers = Workers::start(
        &config.state,
        Intervals {
            hold_expiry: config.hold_expiry_interval,
            availability: config.availability_interval,
            privacy: config.privacy_interval,
            retention: config.retention_interval,
            outbox: config.outbox_interval,
            audit: config.audit_interval,
        },
    );
    let app =
        router(config.state, Zones::default()).into_make_service_with_connect_info::<SocketAddr>();
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    workers.shutdown(WORKER_GRACE).await;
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
