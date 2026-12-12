use std::io;
use std::path::Path;
use std::time::{Instant, UNIX_EPOCH};

use bytes::Bytes;
use kynos::http::etag::ETag;
use kynos::http::media::MediaRanges;
use kynos::response::range::served::{Conditions, Delivery, Served};
use kynos::response::range::source::ByteSource;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::Mutex;
use tracing::warn;

use crate::errors::ShareError;
use crate::vfs::{Vfs, VfsFile};

/// Whatever a file holds: its type is guessed from its name when it is served.
pub struct AnyMedia;

impl MediaRanges for AnyMedia {
    const RANGES: &'static [&'static str] = &["*/*"];
}

/// An opened file, read one span at a time.
///
/// Every span is read from the one handle, so a rename or replacement while
/// the download is in flight cannot mix two files. The path is checked before
/// it is opened, so a symlink swapped in between the two can still redirect
/// the open; doing that needs write access inside the share.
struct OpenFile<F> {
    file: Mutex<F>,
    len: u64,
}

impl<F: VfsFile + 'static> ByteSource for OpenFile<F> {
    type Error = io::Error;

    async fn complete_length(&self) -> io::Result<u64> {
        Ok(self.len)
    }

    async fn read_span(&self, first: u64, last: u64) -> io::Result<Bytes> {
        let span = usize::try_from(last - first + 1).map_err(io::Error::other)?;
        let mut file = self.file.lock().await;
        file.seek(io::SeekFrom::Start(first)).await?;
        let mut buf = vec![0u8; span];
        // A short read is allowed: the rest is asked for again.
        let read = file.read(&mut buf).await?;
        buf.truncate(read);
        Ok(Bytes::from(buf))
    }
}

/// Serve the file at `file_path`, honouring `Range` and the conditional
/// request fields.
pub async fn serve_file<V: Vfs>(
    file_path: &Path,
    conditions: &Conditions,
    vfs: &V,
) -> Result<Delivery<AnyMedia>, ShareError> {
    let open_start = Instant::now();
    let file = vfs.open(file_path).await.map_err(|e| {
        warn!("Failed to open file {:?}: {}", file_path, e);
        ShareError::PathNotFound
    })?;
    crate::metrics::record_file_operation("open", open_start.elapsed());

    // The length comes from the open handle, so it is the length of what is
    // read; the path's metadata only dates it.
    let len = file.size().await.map_err(|e| {
        warn!("Failed to size file {:?}: {}", file_path, e);
        ShareError::Internal
    })?;
    let modified = vfs.metadata(file_path).await.ok().and_then(|m| m.modified);

    let content_type = mime_guess::from_path(file_path)
        .first_or_octet_stream()
        .to_string();
    let filename = vfs
        .file_name(file_path)
        .unwrap_or_else(|| "download".to_string());

    let mut served = Served::<_, AnyMedia>::new(OpenFile {
        file: Mutex::new(file),
        len,
    })
    .inline(filename);
    if let Some(modified) = modified {
        let nanos = modified
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        served = served
            .etag(ETag::strong(format!("{nanos:x}-{len:x}")))
            .last_modified(modified);
    }

    served
        .content_type(content_type)
        .deliver(conditions)
        .await
        .map_err(|e| {
            warn!("Failed to read file {:?}: {}", file_path, e);
            ShareError::Internal
        })
}
