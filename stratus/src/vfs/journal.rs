//! Write journals: where the ranges of a write land before it commits (#2).
//!
//! A write under an exclusive lease never touches its file until it
//! commits. Each range it sends streams, a frame at a time, into the lease's
//! journal: a sparse file in the volume's reserved folder (on the share's
//! filesystem), where every byte sits at the offset it has in the file. A
//! range counts as acknowledged only once all of it is in the journal and
//! synced.
//!
//! # Commit, and what a crash leaves (#3)
//!
//! The journal is a redo log. [`Journal::commit`] works in this order:
//!
//! 1. Write a commit record beside the journal (`<name>.commit.pending`)
//!    naming the file, its device and inode, its birth time and its inode's
//!    generation (as far as its filesystem reports them), the ranges and the
//!    new size, and sync it.
//! 2. Rename it to `<name>.commit` and sync the journal's directory. This is
//!    the commit point: the record is durable, and nothing of the file has
//!    changed yet.
//! 3. Copy the ranges into the file, set its length, and sync the file. The
//!    file's size is in its inode, so syncing the file covers it; no entry
//!    of the file's directory changes.
//! 4. Remove the record and sync the journal's directory, so a record whose
//!    write finished never comes back to replay over a later one. Only then
//!    is the commit acknowledged, and the journal removed.
//!
//! [`recover`], run at startup before anything is served, finishes every
//! journal whose record exists, copying its ranges again (the copy only
//! writes journal bytes at fixed offsets and sets a fixed length, so doing it
//! twice is doing it once), and discards every journal without one: its file
//! was never touched. A crash at any step leaves the old file or the new one,
//! never a mix. A commit that fails with an I/O error past the commit point
//! keeps its record and journal for the next start to finish.
//!
//! Until then, its file takes no other commit: replaying the record at the
//! next start would write over it. Every later commit to the file, through
//! [`Journal::commit`] or [`settle`], first finishes the failed one in
//! place, and is refused where that fails too. The lease's next journal is
//! made beside the one its record names.
//!
//! A failed commit is matched to a later one by its file's device and
//! inode, which only name the file while it exists: once it is removed, a
//! new file may be given the same inode. So the failed commit keeps its file
//! open, which keeps the inode from being reused, until it is finished or
//! its file is found removed (no name left, though the open file survives),
//! when its record and journal are discarded, as recovery discards a write
//! whose file is gone, and only then the file is closed.
//!
//! Where the filesystem could clone a file copy-on-write (a reflink), the
//! journal is used all the same: a clone swapped in by rename would give the
//! file a new inode, which changes its version, breaks its hard links and
//! detaches its open readers, and the journal already copies only the bytes
//! written, never the whole file.
//!
//! [`Journal::commit`] and [`recover`] block: run them off the async
//! runtime's worker threads.
//!
//! A request can be dropped at any await: the request timeout fires, or the
//! client resets its stream. Every write to a journal is positional and runs
//! in a blocking task that holds the journal's I/O lock until the write is on
//! the file, so a write whose request was dropped still finishes before the
//! next one starts, and never lands on top of a range sent after it.

use std::ffi::{OsStr, OsString};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

/// How much of a journal a commit copies at once.
const COPY_CHUNK: usize = 1024 * 1024;

/// What a journal's commit record is named: the journal's name and this.
const RECORD_SUFFIX: &str = ".commit";

/// What a commit record is named while it is written, before the commit
/// point: the journal's name and this.
const PENDING_SUFFIX: &str = ".commit.pending";

/// A commit of this run that failed past its commit point: its record and
/// journal are still in place, and its file may hold part of the write.
#[derive(Debug)]
struct Unfinished {
    /// The device and inode of the file it committed to.
    file: (u64, u64),
    /// That file, kept open so its inode is never given to another file
    /// while this commit is unfinished, and so its removal can be seen.
    held: File,
    record: PathBuf,
    journal: PathBuf,
}

/// The commits of this run that failed past their commit point, until a
/// later commit to their file finishes them.
static UNFINISHED: Mutex<Vec<Unfinished>> = Mutex::new(Vec::new());

fn unfinished() -> MutexGuard<'static, Vec<Unfinished>> {
    UNFINISHED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The file a commit applies to, as recovery finds it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The share's root directory.
    pub root: PathBuf,
    /// The names leading from the root to the file.
    pub names: Vec<Vec<u8>>,
}

/// What a commit record holds: everything recovery needs to finish the
/// write without the server's memory.
#[derive(Debug, Serialize, Deserialize)]
struct Record {
    /// The share's root, as bytes.
    root: Vec<u8>,
    names: Vec<Vec<u8>>,
    /// The file's device and inode when the write committed, so recovery
    /// never writes into another file that took its name since.
    dev: u64,
    ino: u64,
    /// How the file was born, which tells it apart from a later file given
    /// its inode once it was removed. `None` where its filesystem reports
    /// neither a birth time nor a generation, and in a record written before
    /// records held it: recovery then keeps the record rather than replay it
    /// on the device and inode alone.
    #[serde(default)]
    born: Option<Birth>,
    /// The ranges to copy, each `start..end`.
    ranges: Vec<(u64, u64)>,
    /// The file's length once committed.
    size: u64,
}

/// What tells a file apart from every earlier and later file given the same
/// inode, as far as its filesystem reports it: at least one of the two.
/// Neither changes while the file exists, however it is written.
///
/// Both are kept where both are reported, and both must match: a birth time
/// is only as fine as the kernel's clock tick, so a file removed and made
/// again at once can be born at the same time with the same inode, and a
/// generation (random for a new inode on ext4, xfs and tmpfs) is what tells
/// them apart there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Birth {
    /// When the file was created (`statx`'s `stx_btime`): seconds and
    /// nanoseconds.
    time: Option<(i64, u32)>,
    /// The inode's generation (`FS_IOC_GETVERSION`).
    generation: Option<std::ffi::c_long>,
}

impl Birth {
    /// What `file`'s filesystem reports of its birth; `None` where it
    /// reports neither.
    fn of(file: &File) -> Option<Self> {
        let born = Self {
            time: birth_time(file).ok().flatten(),
            generation: generation(file).ok(),
        };
        (born.time.is_some() || born.generation.is_some()).then_some(born)
    }

    /// Whether `file` was born as `self` says, by everything `self` holds.
    /// Fails where `file` cannot be read for any of it.
    fn matches(self, file: &File) -> io::Result<bool> {
        if self.time.is_none() && self.generation.is_none() {
            return Err(io::Error::other("the birth holds nothing to compare"));
        }
        if let Some(time) = self.time {
            let now = birth_time(file)?.ok_or_else(|| {
                io::Error::other("the file's filesystem no longer reports its birth time")
            })?;
            if now != time {
                return Ok(false);
            }
        }
        if let Some(generation_then) = self.generation
            && generation(file)? != generation_then
        {
            return Ok(false);
        }
        Ok(true)
    }
}

/// When `file` was created, where its filesystem reports it.
fn birth_time(file: &File) -> io::Result<Option<(i64, u32)>> {
    use rustix::fs::{AtFlags, StatxFlags, statx};
    let stat = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::BTIME)?;
    Ok((stat.stx_mask & StatxFlags::BTIME.bits() != 0)
        .then_some((stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec)))
}

/// The generation of `file`'s inode, where its filesystem keeps one.
fn generation(file: &File) -> io::Result<std::ffi::c_long> {
    use rustix::ioctl::{Updater, ioctl, opcode};
    use std::ffi::c_long;
    // `FS_IOC_GETVERSION` is `_IOR('v', 1, long)`, though filesystems write
    // an int through it. A zeroed long holds either; only equality between
    // two reads matters, and both are read this same way.
    const FS_IOC_GETVERSION: rustix::ioctl::Opcode = opcode::read::<c_long>(b'v', 1);
    let mut generation: c_long = 0;
    // SAFETY: the opcode is `FS_IOC_GETVERSION`, whose argument is a pointer
    // the kernel writes at most a long through, and `generation` is a long
    // that outlives the call.
    unsafe {
        ioctl(
            file,
            Updater::<FS_IOC_GETVERSION, c_long>::new(&mut generation),
        )
    }?;
    Ok(generation)
}

/// A step of [`Journal::commit`], each reported once it is done. A crash
/// after any of them leaves what [`recover`] finishes or discards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The pending record is written and synced; the commit point is not yet
    /// passed.
    Recorded,
    /// The record is in place and its directory synced: the commit point.
    Committed,
    /// One chunk of a range is copied into the file.
    Copied,
    /// The file has its new length.
    Sized,
    /// The file is synced.
    Synced,
    /// The record is removed and its directory synced.
    Released,
}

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
/// offset the range has in the file. Removed when dropped, unless a commit
/// of it failed past the commit point, when it is kept for [`recover`].
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    file: Arc<File>,
    /// Held by the write to `file` in flight, for as long as it runs, even
    /// once the request that started it is gone.
    io: Arc<tokio::sync::Mutex<()>>,
    /// Whether a commit record of this journal may be in place: set at the
    /// commit point, cleared once the record is removed.
    committed: AtomicBool,
}

impl Journal {
    /// Create the journal `name` in `dir`, creating `dir` where it is
    /// missing. Only the server's user may read either. Where `name` is the
    /// journal of a commit that failed past its commit point, the journal is
    /// `name.1`, or the first of `name.2`, `name.3` and so on that is free.
    pub fn create(dir: &Path, name: &str) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let mut path = dir.join(name);
        let mut tries = 0u32;
        let file = loop {
            let created = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path);
            match created {
                Err(e)
                    if e.kind() == io::ErrorKind::AlreadyExists
                        && unfinished().iter().any(|u| u.journal == path) =>
                {
                    tries += 1;
                    path = dir.join(format!("{name}.{tries}"));
                }
                created => break created?,
            }
        };
        Ok(Self {
            path,
            file: Arc::new(file),
            io: Arc::default(),
            committed: AtomicBool::new(false),
        })
    }

    /// The journal's directory.
    fn dir(&self) -> &Path {
        self.path.parent().unwrap_or_else(|| Path::new("."))
    }

    /// The journal's path with `suffix` appended to its name.
    fn beside(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(suffix);
        PathBuf::from(name)
    }

    /// Run `op` on the journal's file in a blocking task, once every write
    /// started before it has finished. Dropping the future does not stop
    /// `op`: the task holds the I/O lock until `op` returns, so whatever runs
    /// on the file next runs after it.
    async fn run<T: Send + 'static>(
        &self,
        op: impl FnOnce(&File) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let held = self.io.clone().lock_owned().await;
        let file = self.file.clone();
        tokio::task::spawn_blocking(move || {
            let _held = held;
            op(&file)
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Empty the journal, as it was when created.
    pub async fn clear(&self) -> io::Result<()> {
        self.run(|file| file.set_len(0)).await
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
        let mut written: u64 = 0;
        while let Some(frame) = body.next().await {
            let frame = frame.map_err(|e| RangeError::Body(e.to_string()))?;
            let len = u64::try_from(frame.len()).unwrap_or(u64::MAX);
            if len > length - written {
                return Err(RangeError::TooLong);
            }
            let at = offset.saturating_add(written);
            self.run(move |file| file.write_all_at(&frame, at)).await?;
            written += len;
        }
        if written < length {
            return Err(RangeError::TooShort);
        }
        self.run(File::sync_data).await?;
        Ok(())
    }

    /// Copy `ranges` of the journal into `file`, the file `target` names, at
    /// the same offsets, set its length to `size`, and sync it, in the order
    /// the module describes, so a crash at any step leaves the old file or
    /// the new one once [`recover`] runs. Every range must end at or before
    /// `size`; bytes no range covers keep what `file` held, or are zero past
    /// its old end.
    ///
    /// It first finishes any commit to `file` that failed past its commit
    /// point ([`settle`]), and fails, with `file` as that left it, where it
    /// cannot. On an error before the commit point, `file` is untouched. On
    /// one after it, the record and the journal are kept: the next commit to
    /// `file`, or the next start, finishes the write.
    ///
    /// It takes no I/O lock: a write still in flight from a dropped request
    /// belongs to a range that is not acknowledged, and so lies outside
    /// `ranges`, which only acknowledged ranges may be.
    pub fn commit(
        &self,
        ranges: &Ranges,
        file: &File,
        size: u64,
        target: &Target,
    ) -> io::Result<()> {
        self.commit_observed(ranges, file, size, target, &mut |_| {})
    }

    /// [`Journal::commit`], calling `step` after each step it completes.
    pub(crate) fn commit_observed(
        &self,
        ranges: &Ranges,
        file: &File,
        size: u64,
        target: &Target,
        step: &mut dyn FnMut(Step),
    ) -> io::Result<()> {
        if self.committed.load(Ordering::SeqCst) {
            // Its record is the failed commit's, for `settle` or recovery.
            return Err(io::Error::other(
                "the journal's last commit failed past its commit point",
            ));
        }
        settle(file)?;
        // Taken before the commit point, so a failure past it can always hold
        // the file's inode (see `Unfinished::held`).
        let held = file.try_clone()?;
        let meta = file.metadata()?;
        let record = Record {
            root: target.root.as_os_str().as_bytes().to_vec(),
            names: target.names.clone(),
            dev: meta.dev(),
            ino: meta.ino(),
            born: Birth::of(file),
            ranges: ranges.as_slice().to_vec(),
            size,
        };
        let (pending, committed) = (self.beside(PENDING_SUFFIX), self.beside(RECORD_SUFFIX));
        let recorded = write_record(&pending, &record).and_then(|()| {
            step(Step::Recorded);
            std::fs::rename(&pending, &committed)
        });
        if let Err(e) = recorded {
            if let Err(e) = std::fs::remove_file(&pending)
                && e.kind() != io::ErrorKind::NotFound
            {
                warn!("Failed to remove the commit record {:?}: {}", pending, e);
            }
            return Err(e);
        }
        // The record is in place; from here a crash, or a failure, leaves the
        // write for recovery to finish.
        self.committed.store(true, Ordering::SeqCst);
        let finished = (|| {
            sync_dir(self.dir())?;
            step(Step::Committed);
            apply(&self.file, &record, file, step)?;
            std::fs::remove_file(&committed)?;
            sync_dir(self.dir())?;
            step(Step::Released);
            Ok(())
        })();
        match finished {
            Ok(()) => {
                self.committed.store(false, Ordering::SeqCst);
                Ok(())
            }
            Err(e) => {
                error!(
                    "A commit of the write journal {:?} failed past its commit point; \
                     the next commit to its file, or the next start, finishes it: {}",
                    self.path, e
                );
                unfinished().push(Unfinished {
                    file: (record.dev, record.ino),
                    held,
                    record: committed,
                    journal: self.path.clone(),
                });
                Err(e)
            }
        }
    }
}

/// Finish every commit to `file` that failed past its commit point in this
/// run, so its record never replays over what is written to `file` next.
/// Call it before changing `file` other than through [`Journal::commit`],
/// which calls it itself. Fails, leaving `file` to no further change until
/// the next start recovers it, where such a commit cannot be finished.
pub fn settle(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    let key = (meta.dev(), meta.ino());
    // Held throughout, so no other commit to `file` starts while the failed
    // one is finished.
    let mut unfinished = unfinished();
    discard_removed(&mut unfinished);
    // Every inode still matched here is held open, so `key` is the inode the
    // failed commit wrote to, never a later file given it.
    while let Some(at) = unfinished.iter().position(|u| u.file == key) {
        if let Err(e) = finish_in_place(&unfinished[at], file) {
            error!(
                "A commit that failed past its commit point, {:?}, still cannot be \
                 finished: {}",
                unfinished[at].record, e
            );
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "an earlier commit to the file failed past its commit point and \
                     cannot be finished until the next start: {e}"
                ),
            ));
        }
        unfinished.swap_remove(at);
    }
    Ok(())
}

/// Finish the failed commit `unfinished` into `file`, its file, then remove
/// its record and journal. A record that is gone, or names another file,
/// has nothing left to finish.
fn finish_in_place(unfinished: &Unfinished, file: &File) -> io::Result<()> {
    let record: Record = match std::fs::read(&unfinished.record) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if (record.dev, record.ino) != unfinished.file {
        return Ok(());
    }
    let journal = File::open(&unfinished.journal)?;
    apply(&journal, &record, file, &mut |_| {})?;
    release(unfinished)?;
    info!(
        "Finished the commit {:?}, which had failed past its commit point",
        unfinished.record
    );
    Ok(())
}

/// Discard every failed commit whose file has been removed: no name is left
/// for it, so nothing will read what it would write, and its record must not
/// outlive it, or a new file given its inode would take the write, now or at
/// the next start. Each is closed, freeing its inode, only once its record
/// is durably gone; one whose record cannot be removed stays held, to try
/// again at the next [`settle`].
fn discard_removed(unfinished: &mut Vec<Unfinished>) {
    unfinished.retain(|u| {
        match u.held.metadata() {
            Ok(meta) if meta.nlink() == 0 => {}
            Ok(_) => return true,
            Err(e) => {
                warn!(
                    "Cannot tell whether the file of the failed commit {:?} is removed: {}",
                    u.record, e
                );
                return true;
            }
        }
        match release(u) {
            Ok(()) => {
                warn!(
                    "Discarded the commit {:?}, which had failed past its commit point: \
                     its file is removed",
                    u.record
                );
                false
            }
            Err(e) => {
                error!(
                    "Failed to discard the commit {:?}, whose file is removed: {}",
                    u.record, e
                );
                true
            }
        }
    });
}

/// Remove the record of the failed commit `unfinished`, durably, then its
/// journal: a journal without a record is only ever discarded.
fn release(unfinished: &Unfinished) -> io::Result<()> {
    if let Err(e) = std::fs::remove_file(&unfinished.record)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e);
    }
    sync_dir(unfinished.record.parent().unwrap_or_else(|| Path::new(".")))?;
    if let Err(e) = std::fs::remove_file(&unfinished.journal)
        && e.kind() != io::ErrorKind::NotFound
    {
        warn!(
            "Failed to remove the write journal {:?}: {}",
            unfinished.journal, e
        );
    }
    Ok(())
}

impl Drop for Journal {
    fn drop(&mut self) {
        if self.committed.load(Ordering::SeqCst) {
            // Its record names it: recovery needs both.
            return;
        }
        if let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            warn!("Failed to remove the write journal {:?}: {}", self.path, e);
        }
    }
}

/// Write `record` to a new file at `path`, readable only by the server's
/// user, and sync it.
fn write_record(path: &Path, record: &Record) -> io::Result<()> {
    let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()
}

/// Sync the directory at `path`, so the entries made or removed in it are
/// durable.
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Copy the ranges `record` names from `journal` into `file`, set its
/// length, and sync it. Doing it again after it finished, or after a crash
/// part-way, leaves the same file.
fn apply(
    journal: &File,
    record: &Record,
    file: &File,
    step: &mut dyn FnMut(Step),
) -> io::Result<()> {
    let mut buffer = vec![0; COPY_CHUNK];
    for &(start, end) in &record.ranges {
        let mut at = start;
        while at < end {
            let n = usize::try_from(end - at).map_or(COPY_CHUNK, |left| left.min(COPY_CHUNK));
            journal.read_exact_at(&mut buffer[..n], at)?;
            file.write_all_at(&buffer[..n], at)?;
            at += n as u64;
            step(Step::Copied);
        }
    }
    file.set_len(record.size)?;
    step(Step::Sized);
    file.sync_all()?;
    step(Step::Synced);
    Ok(())
}

/// What [`recover`] did with the journals it found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Recovered {
    /// Committed writes finished.
    pub finished: usize,
    /// Journals discarded: never committed, or committed to a file that is
    /// gone or was replaced.
    pub discarded: usize,
    /// Commit records that could not be finished, kept with their journals:
    /// their files may be part-way to the new contents.
    pub kept: Vec<PathBuf>,
}

/// Finish or discard every journal in `dir`, as a previous run left them:
/// one with a commit record is finished, one without is removed, never
/// either half. Run it before anything is served from the files they apply
/// to.
///
/// `open` opens the file a record names for writing, from the share's root
/// and the names under it. An error of kind [`io::ErrorKind::NotFound`]
/// means the file is gone, and its write is discarded; any other keeps the
/// record and its journal, to try again at the next start. A file that is
/// not the one the write committed to, by device and inode and when it was
/// born, is never written: one that may be, but whose birth cannot be
/// compared, keeps the record and its journal.
pub fn recover(
    dir: &Path,
    open: impl Fn(&Path, &[Vec<u8>]) -> io::Result<File>,
) -> io::Result<Recovered> {
    let mut recovered = Recovered::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(recovered),
        Err(e) => return Err(e),
    };
    let (mut records, mut others) = (Vec::new(), Vec::new());
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            warn!(
                "Leaving {:?} in the write journal folder: not a file",
                entry.path()
            );
            continue;
        }
        let name = entry.file_name();
        match strip_suffix(&name, RECORD_SUFFIX) {
            Some(journal) => records.push((entry.path(), dir.join(journal))),
            None => others.push(entry.path()),
        }
    }
    // Each record's journal is the record's to finish or keep, never the
    // sweep's below.
    let named: Vec<PathBuf> = records.iter().map(|(_, journal)| journal.clone()).collect();
    for (record, journal) in records {
        match finish(&record, &journal, &open) {
            Ok(true) => recovered.finished += 1,
            Ok(false) => recovered.discarded += 1,
            Err(e) => {
                error!(
                    "Failed to finish the committed write {:?}; it is kept: {}",
                    record, e
                );
                recovered.kept.push(record);
            }
        }
    }
    // Journals no record names were never committed; their files were never
    // touched. A pending record never reached the commit point.
    for path in others {
        if named.contains(&path) {
            continue;
        }
        let pending = strip_suffix(path.as_os_str(), PENDING_SUFFIX).is_some();
        std::fs::remove_file(&path)?;
        if !pending {
            recovered.discarded += 1;
        }
    }
    sync_dir(dir)?;
    if recovered != Recovered::default() {
        info!(
            "Write journals in {:?}: {} finished, {} discarded, {} kept",
            dir,
            recovered.finished,
            recovered.discarded,
            recovered.kept.len()
        );
    }
    Ok(recovered)
}

/// Finish the committed write `record` names, from `journal`, then remove
/// both. Answers whether it was finished, rather than discarded because its
/// file is gone or replaced.
fn finish(
    record_path: &Path,
    journal_path: &Path,
    open: &impl Fn(&Path, &[Vec<u8>]) -> io::Result<File>,
) -> io::Result<bool> {
    let record: Record =
        serde_json::from_slice(&std::fs::read(record_path)?).map_err(io::Error::other)?;
    let journal = File::open(journal_path)?;
    let root = PathBuf::from(OsString::from_vec(record.root.clone()));
    let finished = match open(&root, &record.names) {
        Ok(file) => {
            let meta = file.metadata()?;
            if (meta.dev(), meta.ino()) == (record.dev, record.ino) && born_as(&record, &file)? {
                apply(&journal, &record, &file, &mut |_| {})?;
                true
            } else {
                warn!(
                    "Discarding the committed write {:?}: its file was replaced",
                    record_path
                );
                false
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            warn!(
                "Discarding the committed write {:?}: its file is gone",
                record_path
            );
            false
        }
        Err(e) => return Err(e),
    };
    // The record goes first, and durably: a journal without one is only ever
    // discarded.
    std::fs::remove_file(record_path)?;
    sync_dir(record_path.parent().unwrap_or_else(|| Path::new(".")))?;
    std::fs::remove_file(journal_path)?;
    Ok(finished)
}

/// Whether `file`, which has the device and inode `record` names, is the
/// file the write committed to rather than a later one given its inode.
/// Fails where that cannot be told: the record holds no birth (its
/// filesystem reports none, or it was written before records kept one), or
/// `file`'s cannot be read.
fn born_as(record: &Record, file: &File) -> io::Result<bool> {
    match record.born {
        Some(born) => born.matches(file),
        None => Err(io::Error::other(
            "the record does not say when its file was born, so its file cannot be told \
             from a later one given the same inode; remove the record to discard the write",
        )),
    }
}

/// `name` without `suffix`, where it ends in it and is more than it.
fn strip_suffix<'a>(name: &'a OsStr, suffix: &str) -> Option<&'a OsStr> {
    name.as_bytes()
        .strip_suffix(suffix.as_bytes())
        .filter(|stem| !stem.is_empty())
        .map(OsStr::from_bytes)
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
        let at = Target {
            root: dir.path().to_path_buf(),
            names: vec![b"target".to_vec()],
        };
        journal
            .commit(&Ranges::covering([(2, 6), (8, 10)]), &target, 12, &at)
            .unwrap();
        assert_eq!(std::fs::read(&target_path).unwrap(), b"01abcd67yz\0\0");
        // A commit leaves no record behind.
        assert_eq!(std::fs::read_dir(&journals).unwrap().count(), 1);
        // Only the ranges given are applied, and a shorter size truncates.
        std::fs::write(&target_path, b"0123456789").unwrap();
        journal
            .commit(&Ranges::covering([(8, 9)]), &target, 9, &at)
            .unwrap();
        assert_eq!(std::fs::read(&target_path).unwrap(), b"01234567y");

        drop(journal);
        assert_eq!(std::fs::read_dir(&journals).unwrap().count(), 0);
    }

    /// Open `names` under `root` for writing, as the server does without the
    /// beneath guard, which these tests do not exercise.
    fn open_plain(root: &Path, names: &[Vec<u8>]) -> io::Result<File> {
        let mut path = root.to_path_buf();
        for name in names {
            path.push(OsStr::from_bytes(name));
        }
        OpenOptions::new().write(true).open(path)
    }

    /// The file a crash test writes: three ranges, one spanning several copy
    /// chunks, over an old file, which the write also extends.
    struct CrashCase {
        dir: PathBuf,
    }

    impl CrashCase {
        const RANGES: [(u64, u64); 3] = [
            (0, 10),
            (COPY_CHUNK as u64 - 5, 2 * COPY_CHUNK as u64 + 7),
            (3 * COPY_CHUNK as u64, 3 * COPY_CHUNK as u64 + 3),
        ];
        const SIZE: u64 = 3 * COPY_CHUNK as u64 + 100;

        fn journals(&self) -> PathBuf {
            self.dir.join("journal")
        }

        fn target(&self) -> PathBuf {
            self.dir.join("file")
        }

        fn old_contents() -> Vec<u8> {
            (0..2 * COPY_CHUNK + 11).map(|i| (i % 251) as u8).collect()
        }

        fn new_contents() -> Vec<u8> {
            let mut new = Self::old_contents();
            new.resize(Self::SIZE as usize, 0);
            for (start, end) in Self::RANGES {
                for byte in &mut new[start as usize..end as usize] {
                    *byte = b'n';
                }
            }
            new
        }

        /// Journal the write, and commit it, calling `step` after each step.
        async fn run(&self, step: &mut dyn FnMut(Step)) -> io::Result<()> {
            let journal = Journal::create(&self.journals(), "j")?;
            for (start, end) in Self::RANGES {
                let body = vec![b'n'; (end - start) as usize];
                let frames = futures::stream::iter([Ok::<_, String>(Bytes::from(body))]);
                journal
                    .write_range(start, end - start, frames)
                    .await
                    .map_err(io::Error::other)?;
            }
            let file = OpenOptions::new().write(true).open(self.target())?;
            let at = Target {
                root: self.dir.clone(),
                names: vec![b"file".to_vec()],
            };
            journal.commit_observed(
                &Ranges::covering(Self::RANGES),
                &file,
                Self::SIZE,
                &at,
                step,
            )
        }
    }

    /// The step [`crash_child`] dies at: 0 before the commit starts, n at the
    /// n-th step the commit reports.
    const CRASH_AT: &str = "STRATUS_TEST_JOURNAL_CRASH_AT";
    /// The folder [`crash_child`] writes in.
    const CRASH_DIR: &str = "STRATUS_TEST_JOURNAL_CRASH_DIR";

    /// Kill this process at once: no destructor, buffer flush or further
    /// system call runs, as when the server is killed.
    fn die() -> ! {
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL)
            .expect("the process could not kill itself");
        unreachable!("the process outlived SIGKILL")
    }

    /// Run in its own process by
    /// `test_a_crash_at_any_step_leaves_the_old_or_the_new_file`, which
    /// names the step to die at; does nothing when run otherwise.
    #[tokio::test]
    #[ignore = "run in its own process by the crash test"]
    async fn crash_child() {
        let (Ok(at), Ok(dir)) = (std::env::var(CRASH_AT), std::env::var(CRASH_DIR)) else {
            return;
        };
        let at: usize = at.parse().unwrap();
        let case = CrashCase {
            dir: PathBuf::from(dir),
        };
        let mut steps = 0;
        let mut step = |_: Step| {
            steps += 1;
            if steps == at {
                die();
            }
        };
        if at == 0 {
            // Journaled, never committed: the client or the server died
            // before the commit.
            let journal = Journal::create(&case.journals(), "j").unwrap();
            journal
                .write_range(
                    0,
                    1,
                    futures::stream::iter([Ok::<_, String>(Bytes::from_static(b"n"))]),
                )
                .await
                .unwrap();
            die();
        }
        case.run(&mut step).await.unwrap();
    }

    /// Killing the server at every step of a commit, then recovering as the
    /// next start does, leaves the old file before the commit point and the
    /// new one from it on: never a mix, and no journal left behind.
    #[test]
    fn test_a_crash_at_any_step_leaves_the_old_or_the_new_file() {
        let (old, new) = (CrashCase::old_contents(), CrashCase::new_contents());
        let mut completed_at = None;
        for at in 0..64 {
            let dir = tempfile::tempdir().unwrap();
            let case = CrashCase {
                dir: dir.path().to_path_buf(),
            };
            std::fs::write(case.target(), &old).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "vfs::journal::tests::crash_child",
                    "--exact",
                    "--ignored",
                    "--test-threads=1",
                ])
                .env(CRASH_AT, at.to_string())
                .env(CRASH_DIR, dir.path())
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            let killed = std::os::unix::process::ExitStatusExt::signal(&status) == Some(9);
            assert!(
                killed || status.success(),
                "step {at}: the child failed: {status}"
            );

            let recovered = recover(&case.journals(), open_plain).unwrap();
            assert!(recovered.kept.is_empty(), "step {at}: {recovered:?}");
            let contents = std::fs::read(case.target()).unwrap();
            // 0 dies before the commit, 1 after the pending record: both
            // before the commit point.
            let expected = if killed && at <= 1 { &old } else { &new };
            assert!(
                contents == *expected,
                "step {at}: the file is {} after recovery",
                if contents == old {
                    "the old one"
                } else if contents == new {
                    "the new one"
                } else {
                    "a mix"
                }
            );
            assert_eq!(
                std::fs::read_dir(case.journals()).unwrap().count(),
                0,
                "step {at}: a journal was left behind"
            );
            if status.success() {
                completed_at = Some(at);
                break;
            }
        }
        // Before the commit, then the pending record, the commit point, four
        // chunks copied, the length, the sync and the release: ten deaths.
        assert_eq!(completed_at, Some(10), "the commit did not run every step");
    }

    /// A commit that fails past its commit point keeps its record and
    /// journal, and recovery finishes it.
    #[tokio::test]
    async fn test_a_commit_failing_past_its_commit_point_is_finished_at_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let case = CrashCase {
            dir: dir.path().to_path_buf(),
        };
        std::fs::write(case.target(), CrashCase::old_contents()).unwrap();
        let mut copied = 0;
        let mut step = |step| {
            if step == Step::Copied {
                copied += 1;
                assert!(copied < 2, "the disk failed mid-copy");
            }
        };
        let failed = std::panic::AssertUnwindSafe(case.run(&mut step));
        assert!(futures::FutureExt::catch_unwind(failed).await.is_err());
        let left = std::fs::read(case.target()).unwrap();
        assert!(left != CrashCase::old_contents() && left != CrashCase::new_contents());

        let recovered = recover(&case.journals(), open_plain).unwrap();
        assert_eq!(
            recovered,
            Recovered {
                finished: 1,
                ..Recovered::default()
            }
        );
        assert_eq!(
            std::fs::read(case.target()).unwrap(),
            CrashCase::new_contents()
        );
        assert_eq!(std::fs::read_dir(case.journals()).unwrap().count(), 0);
    }

    /// A commit that fails past its commit point while the server runs on
    /// holds back every later commit to its file until it is finished: the
    /// lease's next journal is made beside it, a later commit is refused
    /// while the failed one still cannot be finished, and finishes it first
    /// once it can, so no record is left to replay over the later write.
    #[tokio::test]
    async fn test_a_commit_failing_past_its_commit_point_holds_back_later_commits() {
        let dir = tempfile::tempdir().unwrap();
        let journals = dir.path().join("journal");
        let target_path = dir.path().join("file");
        std::fs::write(&target_path, b"0123456789").unwrap();
        let at = Target {
            root: dir.path().to_path_buf(),
            names: vec![b"file".to_vec()],
        };
        let listed = || {
            let mut names: Vec<_> = std::fs::read_dir(&journals)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        // A handle the copy cannot write through fails it past the commit
        // point, as a failing disk does.
        let read_only = File::open(&target_path).unwrap();
        let writable = OpenOptions::new().write(true).open(&target_path).unwrap();

        let first = Journal::create(&journals, "lease").unwrap();
        first.write_range(0, 3, frames(&[b"abc"])).await.unwrap();
        let ranges = Ranges::covering([(0, 3)]);
        assert!(first.commit(&ranges, &read_only, 10, &at).is_err());
        // The same journal takes no second commit over its record.
        assert!(first.commit(&ranges, &writable, 10, &at).is_err());
        drop(first);
        assert_eq!(listed(), ["lease", "lease.commit"]);

        // The lease writes on, in a journal beside the failed one.
        let second = Journal::create(&journals, "lease").unwrap();
        second.write_range(3, 2, frames(&[b"de"])).await.unwrap();
        let ranges = Ranges::covering([(3, 5)]);
        assert_eq!(listed(), ["lease", "lease.1", "lease.commit"]);

        // Refused while the failed commit cannot be finished: nothing of it
        // is recorded or written.
        assert!(second.commit(&ranges, &read_only, 8, &at).is_err());
        assert!(settle(&read_only).is_err());
        assert_eq!(listed(), ["lease", "lease.1", "lease.commit"]);
        assert_eq!(std::fs::read(&target_path).unwrap(), b"0123456789");

        // Once it can be, the failed commit is finished first.
        second.commit(&ranges, &writable, 8, &at).unwrap();
        assert_eq!(std::fs::read(&target_path).unwrap(), b"abcde567");
        assert_eq!(listed(), ["lease.1"]);
        drop(second);

        // Nothing replays over it at the next start, and a truncation
        // without a journal finds nothing left to finish.
        let recovered = recover(&journals, open_plain).unwrap();
        assert_eq!(recovered, Recovered::default());
        assert_eq!(std::fs::read(&target_path).unwrap(), b"abcde567");
        settle(&writable).unwrap();
    }

    /// A commit that failed past its commit point to a file that is then
    /// removed never lands on a new file: the removed file's inode is not
    /// given to another while the failed commit holds it, and the next
    /// commit discards it, record and journal, before freeing the inode, so
    /// neither that commit, one to a file given the inode afterwards, nor the
    /// next start replays it.
    #[tokio::test]
    async fn test_a_failed_commit_to_a_removed_file_never_replays_onto_its_inode() {
        let dir = tempfile::tempdir().unwrap();
        let journals = dir.path().join("journal");
        let target_path = dir.path().join("file");
        std::fs::write(&target_path, b"0123456789").unwrap();
        let at = Target {
            root: dir.path().to_path_buf(),
            names: vec![b"file".to_vec()],
        };
        let listed = || {
            let mut names: Vec<_> = std::fs::read_dir(&journals)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let inode = |file: &File| file.metadata().unwrap().ino();

        let failed = Journal::create(&journals, "removed").unwrap();
        failed.write_range(0, 3, frames(&[b"abc"])).await.unwrap();
        let read_only = File::open(&target_path).unwrap();
        let old = inode(&read_only);
        assert!(
            failed
                .commit(&Ranges::covering([(0, 3)]), &read_only, 10, &at)
                .is_err()
        );
        drop((failed, read_only));
        assert_eq!(listed(), ["removed", "removed.commit"]);

        // Trashed and purged while the server runs; files made after it
        // never get its inode while the failed commit is unfinished. The
        // failed commits are held process-wide, so a `settle` in a test
        // running alongside would discard it and free the inode: none runs
        // while this holds their lock.
        let made: Vec<File> = {
            let _no_settle = unfinished();
            std::fs::remove_file(&target_path).unwrap();
            let made: Vec<File> = (0..32)
                .map(|i| {
                    let path = dir.path().join(format!("new{i}"));
                    std::fs::write(&path, b"zzzzzzzzzz").unwrap();
                    OpenOptions::new().write(true).open(path).unwrap()
                })
                .collect();
            assert!(made.iter().all(|file| inode(file) != old));
            made
        };

        // The next commit, to any file, discards the failed one first.
        let next = Journal::create(&journals, "next").unwrap();
        next.write_range(9, 1, frames(&[b"y"])).await.unwrap();
        let at_new = Target {
            root: dir.path().to_path_buf(),
            names: vec![b"new0".to_vec()],
        };
        next.commit(&Ranges::covering([(9, 10)]), &made[0], 10, &at_new)
            .unwrap();
        drop(next);
        assert_eq!(listed(), Vec::<String>::new());
        assert_eq!(
            std::fs::read(dir.path().join("new0")).unwrap(),
            b"zzzzzzzzzy"
        );

        // A file given the freed inode now, should one be, takes only its
        // own writes, and nothing is left to replay at the next start.
        std::fs::write(&target_path, b"0123456789").unwrap();
        let reborn = OpenOptions::new().write(true).open(&target_path).unwrap();
        settle(&reborn).unwrap();
        assert_eq!(std::fs::read(&target_path).unwrap(), b"0123456789");
        assert_eq!(
            recover(&journals, open_plain).unwrap(),
            Recovered::default()
        );
        assert_eq!(std::fs::read(&target_path).unwrap(), b"0123456789");
    }

    /// A failed commit to a removed file whose record cannot be removed stays
    /// held, record, journal and open file alike, so its inode is never
    /// freed while the record survives; a later commit to another file is not
    /// held back by it, and the first [`settle`] that can remove the record
    /// discards it.
    #[tokio::test]
    async fn test_a_removed_files_failed_commit_stays_held_until_its_record_is_removed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let journals = dir.path().join("journal");
        let target_path = dir.path().join("file");
        std::fs::write(&target_path, b"0123456789").unwrap();
        let other_path = dir.path().join("other");
        std::fs::write(&other_path, b"0123456789").unwrap();
        let other = OpenOptions::new().write(true).open(&other_path).unwrap();
        let at = Target {
            root: dir.path().to_path_buf(),
            names: vec![b"file".to_vec()],
        };
        let listed = || {
            let mut names: Vec<_> = std::fs::read_dir(&journals)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        let record = journals.join("held.commit");
        let held = || {
            unfinished()
                .iter()
                .filter(|u| u.record == record)
                .map(|u| u.held.metadata().unwrap().ino())
                .collect::<Vec<_>>()
        };
        let set_mode = |mode| {
            std::fs::set_permissions(&journals, std::fs::Permissions::from_mode(mode)).unwrap()
        };

        let failed = Journal::create(&journals, "held").unwrap();
        failed.write_range(0, 3, frames(&[b"abc"])).await.unwrap();
        let read_only = File::open(&target_path).unwrap();
        let old = read_only.metadata().unwrap().ino();
        assert!(
            failed
                .commit(&Ranges::covering([(0, 3)]), &read_only, 10, &at)
                .is_err()
        );
        drop((failed, read_only));

        // The failed commits are held process-wide, so a `settle` in a test
        // running alongside would discard this one as soon as its file is
        // removed: none runs until the journal directory refuses the
        // record's removal, while this holds their lock.
        {
            let _no_settle = unfinished();
            std::fs::remove_file(&target_path).unwrap();
            set_mode(0o555);
        }

        // The journal directory refuses the record's removal: the failed
        // commit is kept, still holding its file's inode, and another file's
        // settle goes ahead.
        let kept = settle(&other);
        let after = (held(), listed());
        set_mode(0o755);
        kept.unwrap();
        assert_eq!(
            after,
            (vec![old], vec!["held".into(), "held.commit".into()])
        );

        // Once the record can be removed, the next settle discards it all.
        settle(&other).unwrap();
        assert_eq!(held(), Vec::<u64>::new());
        assert_eq!(listed(), Vec::<String>::new());
        assert_eq!(std::fs::read(&other_path).unwrap(), b"0123456789");
    }

    /// A committed write whose file is gone, or was replaced by another under
    /// its name, is discarded without writing anything; one whose file cannot
    /// be opened, or whose record cannot be read, is kept.
    #[tokio::test]
    async fn test_recovery_writes_only_the_file_the_write_committed_to() {
        let committed = || async {
            let dir = tempfile::tempdir().unwrap();
            let case = CrashCase {
                dir: dir.path().to_path_buf(),
            };
            std::fs::write(case.target(), CrashCase::old_contents()).unwrap();
            let mut step = |step| assert!(step != Step::Committed, "crashed at the commit point");
            let failed = std::panic::AssertUnwindSafe(case.run(&mut step));
            assert!(futures::FutureExt::catch_unwind(failed).await.is_err());
            (dir, case)
        };

        let (_dir, case) = committed().await;
        std::fs::remove_file(case.target()).unwrap();
        let recovered = recover(&case.journals(), open_plain).unwrap();
        assert_eq!(recovered.discarded, 1, "{recovered:?}");
        assert_eq!(std::fs::read_dir(case.journals()).unwrap().count(), 0);

        let (_dir, case) = committed().await;
        std::fs::remove_file(case.target()).unwrap();
        std::fs::write(case.target(), b"another").unwrap();
        let recovered = recover(&case.journals(), open_plain).unwrap();
        assert_eq!(recovered.discarded, 1, "{recovered:?}");
        assert_eq!(std::fs::read(case.target()).unwrap(), b"another");

        let (_dir, case) = committed().await;
        let refused = |_: &Path, _: &[Vec<u8>]| -> io::Result<File> {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        };
        let recovered = recover(&case.journals(), refused).unwrap();
        assert_eq!(recovered.kept.len(), 1, "{recovered:?}");
        // Kept whole, for the next start to finish.
        assert_eq!(std::fs::read_dir(case.journals()).unwrap().count(), 2);
        let recovered = recover(&case.journals(), open_plain).unwrap();
        assert_eq!(recovered.finished, 1, "{recovered:?}");
        assert_eq!(
            std::fs::read(case.target()).unwrap(),
            CrashCase::new_contents()
        );

        let (_dir, case) = committed().await;
        std::fs::write(case.journals().join("j.commit"), b"{").unwrap();
        let recovered = recover(&case.journals(), open_plain).unwrap();
        assert_eq!(recovered.kept.len(), 1, "{recovered:?}");
        assert_eq!(
            std::fs::read(case.target()).unwrap(),
            CrashCase::old_contents()
        );
    }

    /// A file with the device and inode a committed write names, but born
    /// otherwise, is a later file given the inode: its write is discarded
    /// without writing anything. A record that does not say when its file
    /// was born, as one written before records did, is kept, not replayed on
    /// the device and inode alone. Neither depends on the filesystem handing
    /// a freed inode back.
    #[tokio::test]
    async fn test_recovery_tells_a_file_from_a_later_one_given_its_inode() {
        let committed = || async {
            let dir = tempfile::tempdir().unwrap();
            let case = CrashCase {
                dir: dir.path().to_path_buf(),
            };
            std::fs::write(case.target(), CrashCase::old_contents()).unwrap();
            let mut step = |step| assert!(step != Step::Committed, "crashed at the commit point");
            let failed = std::panic::AssertUnwindSafe(case.run(&mut step));
            assert!(futures::FutureExt::catch_unwind(failed).await.is_err());
            (dir, case)
        };
        let rewrite = |case: &CrashCase, edit: &dyn Fn(&mut serde_json::Value)| {
            let path = case.journals().join("j.commit");
            let mut record: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            edit(&mut record);
            std::fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
        };

        let probe = tempfile::tempfile().unwrap();
        let born = Birth::of(&probe).expect("the test's filesystem reports no birth");
        assert!(born.matches(&probe).unwrap());
        // A birth differing in either part alone is another file's: try each
        // part the filesystem reports.
        let parts = [
            (born.time.is_some(), false),
            (false, born.generation.is_some()),
        ];
        for (time, generation) in parts.into_iter().filter(|&(t, g)| t || g) {
            let (_dir, case) = committed().await;
            let target = File::open(case.target()).unwrap();
            let born = Birth::of(&target).unwrap();
            let other = Birth {
                time: born.time.map(|(s, n)| (if time { s - 1 } else { s }, n)),
                generation: born
                    .generation
                    .map(|g| if generation { g.wrapping_add(1) } else { g }),
            };
            assert!(!other.matches(&target).unwrap());
            rewrite(&case, &|record| {
                record["born"] = serde_json::to_value(other).unwrap();
            });
            let recovered = recover(&case.journals(), open_plain).unwrap();
            assert_eq!(recovered.discarded, 1, "{other:?}: {recovered:?}");
            assert_eq!(
                std::fs::read(case.target()).unwrap(),
                CrashCase::old_contents()
            );
            assert_eq!(std::fs::read_dir(case.journals()).unwrap().count(), 0);
        }

        let (_dir, case) = committed().await;
        rewrite(&case, &|record| {
            record.as_object_mut().unwrap().remove("born");
        });
        let recovered = recover(&case.journals(), open_plain).unwrap();
        assert_eq!(recovered.kept.len(), 1, "{recovered:?}");
        assert_eq!(
            std::fs::read(case.target()).unwrap(),
            CrashCase::old_contents()
        );
        assert_eq!(std::fs::read_dir(case.journals()).unwrap().count(), 2);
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

    /// A range dropped while its frame is being written, as the request
    /// timeout or a stream reset drops it, finishes that write before the
    /// range sent again over it starts, so the retry's bytes are what stay.
    #[tokio::test]
    async fn test_a_range_dropped_mid_body_never_lands_over_its_retry() {
        const LEN: usize = 8 * 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::create(dir.path(), "j").unwrap();
        for _ in 0..4 {
            let (more, rest) = futures::channel::mpsc::unbounded::<Result<Bytes, String>>();
            more.unbounded_send(Ok(Bytes::from(vec![b'a'; LEN])))
                .unwrap();
            let mut dropped = Box::pin(journal.write_range(0, 2 * LEN as u64, rest));
            // The first frame goes to the file, and the rest never arrives.
            assert!(futures::poll!(&mut dropped).is_pending());
            drop(dropped);

            let retry = futures::stream::iter([Ok::<_, String>(Bytes::from(vec![b'b'; LEN]))]);
            journal.write_range(0, LEN as u64, retry).await.unwrap();
            let mut read = vec![0; LEN];
            journal.file.read_exact_at(&mut read, 0).unwrap();
            assert!(
                read.iter().all(|&byte| byte == b'b'),
                "the dropped write landed last"
            );
            drop(more);
        }
    }
}
