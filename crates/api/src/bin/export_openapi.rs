//! Escribe la especificación OpenAPI: `export_openapi [destino]` (por defecto `openapi.json`).

use std::{env, fs, path::PathBuf, process::ExitCode};

use api::openapi::ApiDoc;
use utoipa::OpenApi;

fn main() -> ExitCode {
    let path = env::args_os()
        .nth(1)
        .map_or_else(|| PathBuf::from("openapi.json"), PathBuf::from);
    let written = ApiDoc::openapi()
        .to_pretty_json()
        .map_err(std::io::Error::other)
        .and_then(|json| fs::write(&path, json + "\n"));
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("no se pudo escribir {}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}
