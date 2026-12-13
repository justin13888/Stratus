use std::io;
use std::time::SystemTime;

use bytes::Bytes;
use kynos::http::etag::ETag;
use kynos::http::media::MediaRanges;
use kynos::response::range::served::{Conditions, Delivery, Served};
use kynos::response::range::source::ByteSource;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};
use tokio::sync::Mutex;

/// Whatever a file holds: its type is guessed from its name when it is served.
pub struct AnyMedia;

impl MediaRanges for AnyMedia {
    const RANGES: &'static [&'static str] = &["*/*"];
}

/// An opened file, read one span at a time.
///
/// Every span is read from the one handle, so a rename or replacement while
/// the download is in flight cannot mix two files.
struct OpenFile<F> {
    file: Mutex<F>,
    len: u64,
}

impl<F: AsyncRead + AsyncSeek + Unpin + Send + 'static> ByteSource for OpenFile<F> {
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

/// Deliver the opened `file`, `len` bytes long, as `filename`, its type
/// guessed from that name, honouring `Range` and the conditional request
/// fields against `etag` and `modified`.
pub async fn deliver<F: AsyncRead + AsyncSeek + Unpin + Send + 'static>(
    file: F,
    len: u64,
    filename: &str,
    etag: Option<ETag>,
    modified: Option<SystemTime>,
    conditions: &Conditions,
) -> io::Result<Delivery<AnyMedia>> {
    let content_type = mime_guess::from_path(filename)
        .first_or_octet_stream()
        .to_string();
    let mut served = Served::<_, AnyMedia>::new(OpenFile {
        file: Mutex::new(file),
        len,
    })
    .inline(filename.to_string());
    if let Some(etag) = etag {
        served = served.etag(etag);
    }
    if let Some(modified) = modified {
        served = served.last_modified(modified);
    }
    served.content_type(content_type).deliver(conditions).await
}
