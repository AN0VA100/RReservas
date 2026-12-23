//! `ImageSanitizer` (SPEC §9): *magic bytes*, límites anti *decompression bomb* y
//! re-codificación limpia, sin EXIF/GPS ni datos tras la imagen.

use std::{io::Cursor, sync::Arc};

use application::{
    InfraError,
    ports::InfraResult,
    storage::{CleanImage, ImageSanitizer, MAX_IMAGE_BYTES},
};
use domain::types::ImageKind;
use image::{
    DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, codecs::jpeg::JpegEncoder,
    imageops::FilterType,
};
use tokio::sync::Semaphore;

const MAX_SIDE: u32 = 10_000;
/// 40 megapíxeles: cubre la cámara de un teléfono.
const MAX_PIXELS: u64 = 40_000_000;
const MAX_DECODE_ALLOC: u64 = 192 * 1024 * 1024;
const JPEG_QUALITY: u8 = 85;
/// Decodificaciones simultáneas: acota la memoria del proceso.
const CONCURRENCY: usize = 2;

pub struct RasterSanitizer {
    permits: Arc<Semaphore>,
}

impl Default for RasterSanitizer {
    fn default() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(CONCURRENCY)),
        }
    }
}

/// El tipo sale del contenido, nunca del nombre ni de la cabecera.
fn sniff(bytes: &[u8]) -> Option<ImageKind> {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(ImageKind::Jpeg)
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(ImageKind::Png)
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some(ImageKind::Webp)
    } else {
        None
    }
}

fn format(kind: ImageKind) -> ImageFormat {
    match kind {
        ImageKind::Jpeg => ImageFormat::Jpeg,
        ImageKind::Png => ImageFormat::Png,
        ImageKind::Webp => ImageFormat::WebP,
    }
}

fn decode(bytes: &[u8], kind: ImageKind) -> Result<DynamicImage, &'static str> {
    const CORRUPT: &str = "imagen dañada o no admitida";
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format(kind));
    reader.limits(limits);
    // Las dimensiones declaradas se comprueban antes de reservar memoria para los píxeles.
    let mut decoder = reader.into_decoder().map_err(|_| CORRUPT)?;
    let (width, height) = decoder.dimensions();
    if width == 0
        || height == 0
        || width > MAX_SIDE
        || height > MAX_SIDE
        || u64::from(width) * u64::from(height) > MAX_PIXELS
        || decoder.total_bytes() > MAX_DECODE_ALLOC
    {
        return Err("dimensiones de imagen excesivas");
    }
    // La orientación vive en el EXIF que se va a descartar: se aplica a los píxeles.
    let orientation = decoder.orientation().map_err(|_| CORRUPT)?;
    let mut image = DynamicImage::from_decoder(decoder).map_err(|_| CORRUPT)?;
    image.apply_orientation(orientation);
    Ok(image)
}

fn encode(image: &DynamicImage, kind: ImageKind) -> Result<Vec<u8>, image::ImageError> {
    let mut out = Vec::new();
    match kind {
        ImageKind::Jpeg => {
            JpegEncoder::new_with_quality(&mut out, JPEG_QUALITY).encode_image(&image.to_rgb8())?;
        }
        ImageKind::Png => image.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)?,
        ImageKind::Webp => {
            let pixels = if image.color().has_alpha() {
                DynamicImage::ImageRgba8(image.to_rgba8())
            } else {
                DynamicImage::ImageRgb8(image.to_rgb8())
            };
            pixels.write_to(&mut Cursor::new(&mut out), ImageFormat::WebP)?;
        }
    }
    Ok(out)
}

fn clean(bytes: &[u8], declared: ImageKind) -> Result<CleanImage, &'static str> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err("la imagen supera 5 MB");
    }
    let kind = sniff(bytes).ok_or("el contenido no es JPEG, PNG ni WebP")?;
    if kind != declared {
        return Err("el contenido no corresponde al tipo declarado");
    }
    let mut image = decode(bytes, kind)?;
    // Re-codificar puede agrandar el archivo (WebP sin pérdida): se reduce hasta que quepa.
    for _ in 0..8 {
        let encoded = encode(&image, kind).map_err(|_| "no se pudo codificar la imagen")?;
        if encoded.len() <= MAX_IMAGE_BYTES {
            return Ok(CleanImage {
                bytes: encoded,
                kind,
                width: image.width(),
                height: image.height(),
            });
        }
        let smaller = |side: u32| (side / 4 * 3).max(1);
        image = image.resize(
            smaller(image.width()),
            smaller(image.height()),
            FilterType::Triangle,
        );
    }
    Err("la imagen supera 5 MB")
}

impl ImageSanitizer for RasterSanitizer {
    async fn sanitize(
        &self,
        bytes: Vec<u8>,
        declared: ImageKind,
    ) -> InfraResult<Result<CleanImage, &'static str>> {
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|_| InfraError("image_pool".to_owned()))?;
        tokio::task::spawn_blocking(move || {
            let result = clean(&bytes, declared);
            drop(permit);
            result
        })
        .await
        .map_err(|_| InfraError("image_task".to_owned()))
    }
}
