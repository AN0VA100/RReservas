//! Puertos de archivos (SPEC §9): almacenamiento privado y saneamiento de imágenes.

use std::future::Future;

use domain::types::ImageKind;

use crate::ports::InfraResult;

/// Tamaño máximo de una imagen, tanto la subida como la saneada.
pub const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
/// Vida de las URL firmadas de subida y descarga.
pub const PRESIGN_TTL_SECS: u32 = 300;

/// Las claves las genera el servidor: nunca llevan nombres ni datos del usuario.
pub trait StorageProvider: Send + Sync + 'static {
    /// URL para subir exactamente `length` bytes de ese tipo (`PUT`).
    fn presign_put(&self, key: &str, content_type: &str, length: usize) -> InfraResult<String>;
    /// URL de descarga (`GET`), siempre como adjunto y desde un dominio sin cookies.
    fn presign_get(&self, key: &str, filename: &str) -> InfraResult<String>;
    fn put(
        &self,
        key: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> impl Future<Output = InfraResult<()>> + Send;
    /// `None` si no existe o supera `limit`.
    fn get(
        &self,
        key: &str,
        limit: usize,
    ) -> impl Future<Output = InfraResult<Option<Vec<u8>>>> + Send;
    /// Borrar lo que no existe no es un error.
    fn delete(&self, key: &str) -> impl Future<Output = InfraResult<()>> + Send;
}

/// Imagen decodificada y vuelta a codificar: sin metadatos ni carga adicional.
pub struct CleanImage {
    pub bytes: Vec<u8>,
    pub kind: ImageKind,
    pub width: u32,
    pub height: u32,
}

pub trait ImageSanitizer: Send + Sync + 'static {
    /// `Ok(Err(motivo))` si el contenido no es una imagen admisible del tipo declarado.
    fn sanitize(
        &self,
        bytes: Vec<u8>,
        declared: ImageKind,
    ) -> impl Future<Output = InfraResult<Result<CleanImage, &'static str>>> + Send;
}
