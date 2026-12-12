//! Write journals: where the ranges of a write land before it commits (#2).
//!
//! A write under an exclusive lease never touches its file until it
//! commits. Each range it sends streams, a frame at a time, into the lease's
//! journal: a sparse file in the volume's reserved folder (on the share's
//! filesystem), where every byte sits at the offset it has in the file. A
//! range counts as acknowledged only once all of it is in the journal and
//! synced. Commit copies the acknowledged ranges into the file, sets the
//! file's length, and syncs it.
//!
//! Nothing here makes a commit atomic against a crash, or recovers a journal
//! at startup; that is #3's.
//!
//! [`Journal::apply`] blocks: run it off the async runtime's worker threads.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, SeekFrom};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use futures::{Stream, StreamExt};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tracing::warn;

/// How much of a journal [`Journal::apply`] copies at once.
const COPY_CHUNK: usize = 1024 * 1024;

/// A set of byte ranges, each `start..end`, kept sorted, disjoint and
/// merged where they touch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    pub fn new() -> Self {
        Self::default()
    }

    /// The set covering every range in `ranges`, however they overlap. Empty
    /// ranges cover nothing.
    pub fn covering(ranges: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let mut set = Self::new();
        for (start, end) in ranges {
            set.insert(start, end);
        }
        set
    }

    /// Add `start..end`.
    pub fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let (mut start, mut end) = (start, end);
        // Every range touching or overlapping the new one is merged into it.
        let first = self.0.partition_point(|&(_, e)| e < start);
        let last = self.0.partition_point(|&(s, _)| s <= end);
        if first < last {
            start = start.min(self.0[first].0);
            end = end.max(self.0[last - 1].1);
        }
        self.0.splice(first..last, [(start, end)]);
    }

    /// Take `start..end` out.
    pub fn remove(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let first = self.0.partition_point(|&(_, e)| e <= start);
        let last = self.0.partition_point(|&(s, _)| s < end);
        let mut kept = Vec::with_capacity(2);
        if first < last {
            let (s, _) = self.0[first];
            let (_, e) = self.0[last - 1];
            if s < start {
                kept.push((s, start));
            }
            if end < e {
                kept.push((end, e));
            }
        }
        self.0.splice(first..last, kept);
    }

    /// The ranges, in order.
    pub fn as_slice(&self) -> &[(u64, u64)] {
        &self.0
    }

    /// Where the last range ends; 0 for none.
    pub fn end(&self) -> u64 {
        self.0.last().map_or(0, |&(_, end)| end)
    }
}

/// Why a range was not written to a journal in full.
#[derive(Debug, thiserror::Error)]
pub enum RangeError {
    /// The body went on past the length the range declared.
    #[error("the body is longer than the range it declares")]
    TooLong,
    /// The body ended before the length the range declared.
    #[error("the body is shorter than the range it declares")]
    TooShort,
    /// The body could not be read: the client went away or broke the stream.
    #[error("the body could not be read: {0}")]
    Body(String),
    /// The journal could not be written.
    #[error("the journal could not be written: {0}")]
    Io(#[from] io::Error),
}

/// One lease's journal: a sparse file holding each range it was sent at the
/// offset the range has in the file. Removed when dropped.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    file: File,
}

impl Journal {
    /// Create the journal `name` in `dir`, creating `dir` where it is
    /// missing. Only the server's user may read either.
    pub fn create(dir: &Path, name: &str) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let path = dir.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self { path, file })
    }

    /// Empty the journal, as it was when created.
    pub fn clear(&self) -> io::Result<()> {
        self.file.set_len(0)
    }

    /// Write `body`, which must be exactly `length` bytes, at `offset`, and
    /// sync it.
    ///
    /// The body is written as it arrives; no more of it than one frame is
    /// held. A frame that would carry the range past `length` is refused
    /// before any of it is written. On an error, the part of the range
    /// already written stays in the journal, so the caller must not count
    /// any of the range as written.
    pub async fn write_range<S, E>(
        &self,
        offset: u64,
        length: u64,
        mut body: S,
    ) -> Result<(), RangeError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        // Writes under one lease are serialized by the caller, so sharing the
        // file position with the journal's own handle is harmless.
        let mut file = tokio::fs::File::from_std(self.file.try_clone()?);
        let streamed = async {
            file.seek(SeekFrom::Start(offset)).await?;
            let mut written: u64 = 0;
            while let Some(frame) = body.next().await {
                let frame = frame.map_err(|e| RangeError::Body(e.to_string()))?;
                let len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
                if len > length - written {
                    return Err(RangeError::TooLong);
                }
                file.write_all(&frame).await?;
                written += len;
            }
            if written < length {
                return Err(RangeError::TooShort);
            }
            Ok(())
        }
        .await;
        // Always wait for the last write, even after an error: one left in
        // flight would land after the next range had written over it.
        let flushed = file.flush().await;
        streamed?;
        flushed?;
        file.sync_data().await?;
        Ok(())
    }

    /// Copy `ranges` of the journal into `target` at the same offsets, set
    /// `target`'s length to `size`, and sync it. Every range must end at or
    /// before `size`; bytes no range covers keep what `target` held, or are
    /// zero past its old end.
    pub fn apply(&self, ranges: &Ranges, target: &File, size: u64) -> io::Result<()> {
        let mut buffer = vec![0; COPY_CHUNK];
        for &(start, end) in ranges.as_slice() {
            let mut at = start;
            while at < end {
                let n = usize::try_from(end - at).map_or(COPY_CHUNK, |left| left.min(COPY_CHUNK));
                self.file.read_exact_at(&mut buffer[..n], at)?;
                target.write_all_at(&buffer[..n], at)?;
                at += n as u64;
            }
        }
        target.set_len(size)?;
        target.sync_all()
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            warn!("Failed to remove the write journal {:?}: {}", self.path, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn frames(parts: &[&'static [u8]]) -> impl Stream<Item = Result<Bytes, String>> + Unpin {
        futures::stream::iter(
            parts
                .iter()
                .map(|p| Ok(Bytes::from_static(p)))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn test_ranges_merge_and_split() {
        let mut set = Ranges::covering([(10, 20), (30, 40), (20, 25)]);
        assert_eq!(set.as_slice(), [(10, 25), (30, 40)]);
        set.insert(0, 5);
        set.insert(24, 31);
        assert_eq!(set.as_slice(), [(0, 5), (10, 40)]);
        set.remove(12, 15);
        assert_eq!(set.as_slice(), [(0, 5), (10, 12), (15, 40)]);
        set.remove(0, 100);
        assert_eq!(set, Ranges::new());
        set.insert(7, 7);
        assert_eq!(set, Ranges::new());
        assert_eq!(Ranges::covering([(3, 9)]).end(), 9);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        /// Any sequence of inserts and removes covers exactly the bytes a
        /// byte-by-byte model does, and stays sorted, disjoint and merged.
        #[test]
        fn ranges_match_a_byte_model(
            ops in proptest::collection::vec((any::<bool>(), 0u64..64, 0u64..64), 0..32)
        ) {
            let mut set = Ranges::new();
            let mut model = [false; 64];
            for (add, a, b) in ops {
                let (start, end) = (a.min(b), a.max(b));
                if add {
                    set.insert(start, end);
                } else {
                    set.remove(start, end);
                }
                for byte in &mut model[start as usize..end as usize] {
                    *byte = add;
                }
            }
            let mut covered = [false; 64];
            for &(start, end) in set.as_slice() {
                for byte in &mut covered[start as usize..end as usize] {
                    *byte = true;
                }
            }
            prop_assert_eq!(covered, model);
            for pair in set.as_slice().windows(2) {
                prop_assert!(pair[0].0 < pair[0].1 && pair[0].1 < pair[1].0, "{:?}", set);
            }
        }
    }

    #[tokio::test]
    async fn test_writes_ranges_and_applies_them() {
        let dir = tempfile::tempdir().unwrap();
        let journals = dir.path().join("journal");
        let journal = Journal::create(&journals, "j").unwrap();
        journal
            .write_range(2, 4, frames(&[b"ab", b"cd"]))
            .await
            .unwrap();
        journal.write_range(8, 2, frames(&[b"yz"])).await.unwrap();

        let target_path = dir.path().join("target");
        std::fs::write(&target_path, b"0123456789").unwrap();
        let target = OpenOptions::new().write(true).open(&target_path).unwrap();
        journal
            .apply(&Ranges::covering([(2, 6), (8, 10)]), &target, 12)
            .unwrap();
        assert_eq!(std::fs::read(&target_path).unwrap(), b"01abcd67yz\0\0");
        // Only the ranges given are applied, and a shorter size truncates.
        std::fs::write(&target_path, b"0123456789").unwrap();
        journal
            .apply(&Ranges::covering([(8, 9)]), &target, 9)
            .unwrap();
        assert_eq!(std::fs::read(&target_path).unwrap(), b"01234567y");

        drop(journal);
        assert_eq!(std::fs::read_dir(&journals).unwrap().count(), 0);
    }

    #[tokio::test]
    async fn test_a_body_must_be_the_length_it_declares() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::create(dir.path(), "j").unwrap();
        assert!(matches!(
            journal.write_range(0, 3, frames(&[b"ab", b"cd"])).await,
            Err(RangeError::TooLong)
        ));
        // Nothing of the frame that went past the range was written.
        assert_eq!(std::fs::metadata(dir.path().join("j")).unwrap().len(), 2);
        assert!(matches!(
            journal.write_range(0, 3, frames(&[b"ab"])).await,
            Err(RangeError::TooShort)
        ));
        let broken = futures::stream::iter(vec![Ok(Bytes::from_static(b"a")), Err("reset")]);
        assert!(matches!(
            journal.write_range(0, 3, broken).await,
            Err(RangeError::Body(_))
        ));
        // A journal name is never reused.
        assert!(Journal::create(dir.path(), "j").is_err());
    }
}
