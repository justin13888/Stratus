//! Writes by node ID (#2): creating entries, ranged writes to a file, and
//! the explicit commit that makes them the file's contents.
//!
//! A file is written under an exclusive lease (`leases`), in ranges. Each
//! range names the lease, its fencing token, the file's version it applies
//! to, and where it goes; the server checks the caller's grant, the node,
//! the lease, the token and the version, in that order, before it reads a
//! byte of the body. The body then streams into the lease's write journal
//! (`vfs::journal`), never into memory, held to the length the range
//! declares as it arrives. A range is acknowledged only once all of it is in
//! the journal.
//!
//! Nothing reaches the file until the client commits: it states the ranges
//! it sent and the file's new size, the server applies them only when they
//! are exactly the ranges it acknowledged, and answers with the file's new
//! version. A client interrupted mid-write asks which ranges were
//! acknowledged (`journal`) and sends the rest.
//!
//! A new file is created empty (`children`), then written like any other.
//!
//! The journal lives as long as its lease: releasing the lease, or losing it
//! to expiry or a restart, discards what was not committed. A commit is
//! crash-safe: once it passes its commit point, a crash leaves the write for
//! the next start to finish (`vfs::journal::recover`), and before it, the
//! file untouched.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures::TryStreamExt;
use http_body_util::BodyExt;
use kynos::error::rejection::BodyRejection;
use kynos::extract::FromRequest;
use kynos::extract::describe::{Describe, RequestContent};
use kynos::http::body::Body;
use kynos::http::{Parts, header};
use kynos::prelude::*;
use kynos::router::operation::OperationCx;
use kynos::schema::registry::Registry;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use super::index::{self, NodeId};
use super::leases::LeaseError;
use super::{Node, NodePath, Share, blocking, node, parse_id};
use crate::auth::AccessToken;
use crate::errors::ShareError;
use crate::leases::{LeaseId, Leases, Refusal};
use crate::shares::authz::Access;
use crate::shares::directory::EntryKind;
use crate::shares::{LocalShares, record_share_request};
use crate::vfs::beneath::{Kind, Meta};
use crate::vfs::journal::{self, Journal, RangeError, Ranges, Target};

/// The largest size a file may be written to: the largest offset the
/// filesystem's interfaces take.
pub const MAX_FILE_SIZE: u64 = i64::MAX as u64;

/// The media type of a range's body.
const OCTET_STREAM: &str = "application/octet-stream";

/// What a write answers when it cannot do what was asked.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum WriteError {
    /// The file is no longer the version the write applies to: something
    /// else changed it. Read it again, and write against its new version.
    #[error("the file is no longer the version the write applies to")]
    #[problem(
        status = 412,
        title = "Stale version",
        type = "urn:stratus:problem:stale-version"
    )]
    StaleVersion {
        /// The file's version now.
        #[problem(extension)]
        version: String,
    },

    /// The fencing token is not the newest issued for the file: a newer
    /// exclusive lease was granted since. Acquire a new lease.
    #[error("the fencing token is older than the file's newest; acquire a new lease")]
    #[problem(
        status = 409,
        title = "Stale fencing token",
        type = "urn:stratus:problem:stale-token"
    )]
    StaleToken,

    /// The ranges the commit states are not the ranges the server
    /// acknowledged under the lease. Ask for the acknowledged ranges, send
    /// what is missing, and commit again.
    #[error("the ranges stated are not the ranges acknowledged under the lease")]
    #[problem(
        status = 409,
        title = "Ranges do not match",
        type = "urn:stratus:problem:ranges-mismatch"
    )]
    RangesMismatch,

    /// Another range is being written, or a commit applied, under the same
    /// lease. Send one range at a time.
    #[error("another write under this lease is in progress; send one range at a time")]
    #[problem(
        status = 409,
        title = "Write in progress",
        type = "urn:stratus:problem:write-in-progress"
    )]
    Busy,

    /// An entry already holds the name.
    #[error("an entry already holds that name")]
    #[problem(status = 409, title = "Name taken")]
    Exists,

    /// The range, or the body sent for it, is not one that can be written.
    /// The detail says why.
    #[error("{0}")]
    #[problem(status = 400, title = "Bad range")]
    BadRange(&'static str),

    /// The range is longer than one write may carry. Send it as several.
    #[error("a range carries at most {limit} bytes; send it as several")]
    #[problem(status = 413, title = "Range too large")]
    TooLarge {
        /// The most bytes one range may carry.
        #[problem(extension)]
        limit: u64,
    },

    #[error(transparent)]
    #[problem(include)]
    Lease(LeaseError),
}

/// One range of a file: `length` bytes from `offset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Schema, Serialize, Deserialize)]
pub struct ByteRange {
    pub offset: u64,
    pub length: u64,
}

impl ByteRange {
    /// Where the range ends, if that is inside the largest file.
    fn end(self) -> Option<u64> {
        self.offset
            .checked_add(self.length)
            .filter(|end| *end <= MAX_FILE_SIZE)
    }
}

/// What the server holds of a write under a lease.
#[derive(Debug, Schema, Serialize)]
pub struct WriteProgress {
    /// The file's version the acknowledged ranges apply to; absent before
    /// the first range.
    pub base_version: Option<String>,
    /// The ranges acknowledged, merged where they touch, in order.
    pub ranges: Vec<ByteRange>,
}

impl WriteProgress {
    fn of(written: Option<&Written>) -> Self {
        Self {
            base_version: written.map(|w| w.base_version.clone()),
            ranges: written.map_or_else(Vec::new, |w| byte_ranges(&w.ranges)),
        }
    }
}

fn byte_ranges(ranges: &Ranges) -> Vec<ByteRange> {
    ranges
        .as_slice()
        .iter()
        .map(|&(start, end)| ByteRange {
            offset: start,
            length: end - start,
        })
        .collect()
}

/// The lease a write is sent under.
#[derive(QueryParams)]
pub struct LeaseParams {
    /// The exclusive lease's ID.
    pub lease: String,
    /// The lease's fencing token.
    pub fencing_token: u64,
}

/// Where one range goes, and what it applies to.
#[derive(QueryParams)]
pub struct RangeParams {
    /// The exclusive lease's ID.
    pub lease: String,
    /// The lease's fencing token.
    pub fencing_token: u64,
    /// The file's version the write applies to, as the node describes it.
    pub base_version: String,
    /// Where in the file the range starts.
    pub offset: u64,
    /// How many bytes the range holds: exactly as many as the body.
    #[schema(minimum = 1)]
    pub length: u64,
}

/// What a commit takes.
#[derive(Debug, Schema, Deserialize)]
pub struct CommitRequest {
    /// The exclusive lease's ID.
    pub lease: String,
    /// The lease's fencing token.
    pub fencing_token: u64,
    /// The file's version the write applies to.
    pub base_version: String,
    /// The ranges the client sent, which must be exactly the ranges
    /// acknowledged. Overlapping or touching ranges are merged.
    pub ranges: Vec<ByteRange>,
    /// The file's length once committed: shorter than now truncates it,
    /// longer extends it with zeros where no range was written. At least
    /// where the last range ends.
    pub size: u64,
}

/// What creating an entry takes.
#[derive(Debug, Schema, Deserialize)]
pub struct NewChild {
    /// Its name: one name the name policy accepts, compared byte for byte.
    pub name: String,
    /// A file, created empty, or a directory.
    pub kind: EntryKind,
}

/// What creating an entry answers with.
#[derive(Reply)]
pub enum Created {
    /// The entry was created.
    #[reply(status = 201, description = "the entry was created")]
    Created(Node),
}

/// A range's body: `application/octet-stream`, handed to the handler
/// unread, so nothing of it is read before the write is authorized.
pub struct RangeBody(Body);

impl<C: Sync> FromRequest<C> for RangeBody {
    type Rejection = BodyRejection;

    async fn from_request(
        parts: &mut Parts,
        body: Body,
        _context: &C,
    ) -> Result<Self, BodyRejection> {
        let received = parts
            .headers
            .get(header::CONTENT_TYPE)
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
        let essence = received
            .as_deref()
            .map(|value| value.split(';').next().unwrap_or_default().trim());
        if !essence.is_some_and(|essence| essence.eq_ignore_ascii_case(OCTET_STREAM)) {
            return Err(BodyRejection::UnsupportedMediaType { received });
        }
        if let Some(coding) = parts.headers.get(header::CONTENT_ENCODING)
            && !coding.as_bytes().eq_ignore_ascii_case(b"identity")
        {
            return Err(BodyRejection::UnsupportedCoding {
                received: String::from_utf8_lossy(coding.as_bytes()).into_owned(),
            });
        }
        Ok(Self(body))
    }
}

impl Describe for RangeBody {
    fn describe(operation: &mut OperationCx<'_>) {
        let body = Self::request_body(operation.registry());
        operation.read_request_body(body);
    }
}

impl RequestContent for RangeBody {
    fn media_types() -> Vec<&'static str> {
        vec![OCTET_STREAM]
    }

    fn request_body(_registry: &mut Registry) -> kynos::openapi::RequestBody {
        kynos::openapi::RequestBody::new(
            OCTET_STREAM,
            kynos::openapi::MediaType::new(kynos::openapi::Schema::Object(Box::default())),
        )
    }
}

/// The write journals of the live exclusive leases, by lease.
#[derive(Clone, Default)]
pub struct Journals(Arc<Mutex<HashMap<LeaseId, Arc<Slot>>>>);

/// One lease's journal, and whose it is.
struct Slot {
    /// The index key of the lease's share.
    share: String,
    node: NodeId,
    holder: i64,
    /// What was written, once a range was; held while a range is written or
    /// the write committed.
    written: Arc<tokio::sync::Mutex<Option<Written>>>,
}

/// What was written under a lease.
struct Written {
    journal: Journal,
    /// The file's version the ranges apply to.
    base_version: String,
    /// The ranges acknowledged.
    ranges: Ranges,
}

impl Journals {
    fn slots(&self) -> std::sync::MutexGuard<'_, HashMap<LeaseId, Arc<Slot>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The slot of `lease`, the holder's lease on `node` in the share, made
    /// where there is none. Making one first discards every journal whose
    /// lease is no longer live.
    fn slot(
        &self,
        leases: &Leases,
        (share, node, lease, holder): (&str, NodeId, LeaseId, i64),
    ) -> Arc<Slot> {
        if let Some(slot) = self.slots().get(&lease) {
            return slot.clone();
        }
        self.sweep(leases);
        self.slots()
            .entry(lease)
            .or_insert_with(|| {
                Arc::new(Slot {
                    share: share.to_string(),
                    node,
                    holder,
                    written: Arc::new(tokio::sync::Mutex::new(None)),
                })
            })
            .clone()
    }

    /// The slot of `lease`, where one was made.
    fn get(&self, lease: LeaseId) -> Option<Arc<Slot>> {
        self.slots().get(&lease).cloned()
    }

    /// Discard the journal of `lease`, with everything not committed.
    pub fn discard(&self, lease: LeaseId) {
        self.slots().remove(&lease);
    }

    /// [`Journals::discard`], where the journal is `holder`'s: a caller
    /// naming someone else's lease discards nothing of theirs.
    fn discard_own(&self, lease: LeaseId, holder: i64) {
        let mut slots = self.slots();
        if slots.get(&lease).is_some_and(|slot| slot.holder == holder) {
            slots.remove(&lease);
        }
    }

    /// Discard every journal whose lease is no longer live.
    fn sweep(&self, leases: &Leases) {
        let held: Vec<_> = self
            .slots()
            .iter()
            .map(|(lease, slot)| (*lease, slot.share.clone(), slot.holder))
            .collect();
        for (lease, share, holder) in held {
            match leases.mode(&share, lease, holder) {
                Ok(Some(_)) => {}
                Ok(None) => self.discard(lease),
                Err(e) => warn!("Failed to check lease {} of a write journal: {}", lease, e),
            }
        }
    }
}

/// Check that `holder` may write `id` under `lease` with `token`: the node
/// is known, and the lease is a live exclusive one on it whose token is the
/// newest. Answers the names leading to the node.
fn check_lease(
    share: &Share,
    leases: &Leases,
    journals: &Journals,
    (id, lease, holder, token): (NodeId, LeaseId, i64, u64),
) -> Result<Vec<Vec<u8>>, WriteError> {
    let names = share.names(id)?;
    match leases
        .check_write(&share.key, id, lease, holder, token)
        .map_err(ShareError::from)?
    {
        Ok(()) => Ok(names),
        Err(Refusal::Fenced) => Err(WriteError::StaleToken),
        Err(Refusal::Gone) => {
            journals.discard_own(lease, holder);
            Err(LeaseError::Expired.into())
        }
        Err(refusal) => {
            error!(
                "A write's lease check was refused unexpectedly: {}",
                refusal
            );
            Err(ShareError::Internal.into())
        }
    }
}

/// What the file of `id`, which `meta` describes, answers a write applying
/// to `base_version` with, where it is not that version of a file.
fn check_version(
    share: &Share,
    id: NodeId,
    meta: &Meta,
    base_version: &str,
) -> Result<(), WriteError> {
    match meta.kind {
        Kind::File if meta.version == base_version => Ok(()),
        Kind::File => Err(WriteError::StaleVersion {
            version: meta.version.clone(),
        }),
        Kind::Directory => Err(ShareError::WrongKind("the node is a directory, not a file").into()),
        Kind::Other => Err(share.retire(id).into()),
    }
}

fn parse_lease(text: &str) -> Result<LeaseId, WriteError> {
    text.parse().map_err(|_| LeaseError::BadId.into())
}

/// Creates a file, empty, or a directory in a directory, and gives its ID.
///
/// Never replaces an entry: a name already taken is refused. A file is then
/// written by ranges under an exclusive lease.
#[kynos::post("/shares/{share}/nodes/{id}/children")]
pub async fn create_child(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(parent): Path<NodePath>,
    Json(request): Json<NewChild>,
) -> Result<Created, WriteError> {
    let result = async {
        let share =
            Share::authorize_for(&state, &caller.user, &parent.share, Access::Write).await?;
        let id = parse_id(&parent.id)?;
        crate::names::check(std::ffi::OsStr::new(&request.name))
            .map_err(|invalid| ShareError::BadPath(invalid.reason()))?;
        let username = caller.user.username.clone();
        blocking(move || {
            let names = share.names(id)?;
            let name = request.name.into_bytes();
            let kind = match request.kind {
                EntryKind::File => Kind::File,
                EntryKind::Directory => Kind::Directory,
            };
            let root = share.open_root()?;
            match root.stat(&names) {
                Ok(meta) if meta.kind == Kind::Directory => {}
                Ok(meta) if meta.kind == Kind::File => {
                    return Err(ShareError::WrongKind("the node is a file, not a directory").into());
                }
                Ok(_) => return Err(share.retire(id).into()),
                Err(e) => return Err(share.unreachable(id, &e).into()),
            }
            let meta = match root.create(&names, &name, kind) {
                Ok(meta) => meta,
                Err(e)
                    if rustix::io::Errno::from_io_error(&e) == Some(rustix::io::Errno::EXIST) =>
                {
                    return Err(WriteError::Exists);
                }
                Err(e) => return Err(share.unreachable(id, &e).into()),
            };
            let (child, epoch) = share
                .store
                .transaction(|tx| {
                    let child = index::child(tx, &share.key, id, &name)?;
                    Ok((child, index::epoch(tx, &share.key)?))
                })
                .map_err(ShareError::from)?;
            info!(
                "User {:?} created {:?} in node {} of share '{}'",
                username,
                String::from_utf8_lossy(&name),
                id,
                share.name
            );
            node(child, &name, meta, epoch).ok_or_else(|| ShareError::Internal.into())
        })
        .await
    }
    .await;
    record_share_request(&state, &parent.share, 0, result.is_ok());
    result.map(Created::Created)
}

/// Writes one range of a file into the lease's write journal.
///
/// The lease, its fencing token, the file's version and the range are
/// checked before any of the body is read. The body must be exactly
/// `length` bytes. The file itself is not changed until the write is
/// committed. Ranges under one lease are written one at a time.
#[kynos::put("/shares/{share}/nodes/{id}/content")]
pub async fn write_range(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(target): Path<NodePath>,
    Query(range): Query<RangeParams>,
    body: RangeBody,
) -> Result<Json<WriteProgress>, WriteError> {
    let length = range.length;
    let result = async {
        let share =
            Share::authorize_for(&state, &caller.user, &target.share, Access::Write).await?;
        let id = parse_id(&target.id)?;
        let lease = parse_lease(&range.lease)?;
        let end = ByteRange {
            offset: range.offset,
            length,
        }
        .end()
        .ok_or(WriteError::BadRange("the range ends past the largest file"))?;
        if length == 0 {
            return Err(WriteError::BadRange("a range holds at least one byte"));
        }
        if length > state.max_range {
            return Err(WriteError::TooLarge {
                limit: state.max_range,
            });
        }

        let holder = caller.user.id;
        let (leases, journals) = (state.leases.clone(), state.journals.clone());
        let base_version = range.base_version.clone();
        let (slot, journals_dir) = blocking(move || {
            let names = check_lease(
                &share,
                &leases,
                &journals,
                (id, lease, holder, range.fencing_token),
            )?;
            let meta = match share.open_root()?.stat(&names) {
                Ok(meta) => meta,
                Err(e) => return Err(share.unreachable(id, &e).into()),
            };
            check_version(&share, id, &meta, &base_version)?;
            let slot = journals.slot(&leases, (&share.key, id, lease, holder));
            Ok::<_, WriteError>((slot, share.journals))
        })
        .await?;

        let mut written = slot.written.try_lock().map_err(|_| WriteError::Busy)?;
        if written
            .as_ref()
            .is_none_or(|w| w.base_version != range.base_version)
        {
            // The first range, or the file changed under the ranges written
            // so far: start again from this version.
            let journal = match written.take() {
                Some(old) => {
                    old.journal.clear().await.map_err(journal_failed)?;
                    old.journal
                }
                None => {
                    let name = lease.to_string();
                    tokio::task::spawn_blocking(move || Journal::create(&journals_dir, &name))
                        .await
                        .map_err(|e| {
                            error!("Creating a write journal failed to run: {}", e);
                            WriteError::from(ShareError::Internal)
                        })?
                        .map_err(journal_failed)?
                }
            };
            *written = Some(Written {
                journal,
                base_version: range.base_version.clone(),
                ranges: Ranges::new(),
            });
        }
        let progress = written.as_mut().expect("the write was just started");
        // Whatever this range overwrites is no longer acknowledged until all
        // of it arrives.
        progress.ranges.remove(range.offset, end);
        let frames = body.0.into_data_stream().map_err(|e| e.to_string());
        match progress
            .journal
            .write_range(range.offset, length, frames)
            .await
        {
            Ok(()) => {}
            Err(RangeError::TooLong) => {
                return Err(WriteError::BadRange(
                    "the body is longer than the range it declares",
                ));
            }
            Err(RangeError::TooShort) => {
                return Err(WriteError::BadRange(
                    "the body is shorter than the range it declares",
                ));
            }
            Err(RangeError::Body(e)) => {
                warn!("A range of node {} was cut short: {}", id, e);
                return Err(WriteError::BadRange("the body was cut short"));
            }
            Err(RangeError::Io(e)) => return Err(journal_failed(e)),
        }
        progress.ranges.insert(range.offset, end);
        Ok(WriteProgress::of(Some(&*progress)))
    }
    .await;
    let bytes = if result.is_ok() { length } else { 0 };
    record_share_request(&state, &target.share, bytes, result.is_ok());
    result.map(Json)
}

/// Tells which ranges of a write the server acknowledged under a lease, so
/// a client interrupted mid-write sends only the rest.
#[kynos::get("/shares/{share}/nodes/{id}/journal")]
pub async fn get_journal(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(target): Path<NodePath>,
    Query(params): Query<LeaseParams>,
) -> Result<Json<WriteProgress>, WriteError> {
    let result = async {
        let share =
            Share::authorize_for(&state, &caller.user, &target.share, Access::Write).await?;
        let id = parse_id(&target.id)?;
        let lease = parse_lease(&params.lease)?;
        let holder = caller.user.id;
        let (leases, journals) = (state.leases.clone(), state.journals.clone());
        let slot = blocking(move || {
            check_lease(
                &share,
                &leases,
                &journals,
                (id, lease, holder, params.fencing_token),
            )?;
            Ok::<_, WriteError>(journals.get(lease))
        })
        .await?;
        let Some(slot) = slot else {
            return Ok(WriteProgress::of(None));
        };
        let written = slot.written.try_lock().map_err(|_| WriteError::Busy)?;
        Ok(WriteProgress::of(written.as_ref()))
    }
    .await;
    record_share_request(&state, &target.share, 0, result.is_ok());
    result.map(Json)
}

/// Commits a write: applies the ranges acknowledged under the lease to the
/// file, sets its size, and gives the file's new version.
///
/// The ranges stated must be exactly the ranges acknowledged. Compare the
/// version answered with what the client holds before trusting its copy.
/// The lease stays live for further writes; its journal is emptied.
#[kynos::post("/shares/{share}/nodes/{id}/commit")]
pub async fn commit_write(
    Auth(caller): Auth<AccessToken>,
    Inject(state): Inject<LocalShares>,
    Path(target): Path<NodePath>,
    Json(request): Json<CommitRequest>,
) -> Result<Json<Node>, WriteError> {
    let result = async {
        let share =
            Share::authorize_for(&state, &caller.user, &target.share, Access::Write).await?;
        let id = parse_id(&target.id)?;
        let lease = parse_lease(&request.lease)?;
        let stated = request
            .ranges
            .iter()
            .map(|range| Some((range.offset, range.end()?)))
            .collect::<Option<Vec<_>>>()
            .map(Ranges::covering)
            .ok_or(WriteError::BadRange("a range ends past the largest file"))?;
        if request.size > MAX_FILE_SIZE {
            return Err(WriteError::BadRange("the size is past the largest file"));
        }
        if stated.end() > request.size {
            return Err(WriteError::BadRange("a range ends past the size"));
        }

        let holder = caller.user.id;
        let (leases, journals) = (state.leases.clone(), state.journals.clone());
        let slot = journals.get(lease);
        let written = match &slot {
            Some(slot) if slot.node == id && slot.holder == holder => Some(
                slot.written
                    .clone()
                    .try_lock_owned()
                    .map_err(|_| WriteError::Busy)?,
            ),
            _ => None,
        };
        let username = caller.user.username.clone();
        blocking(move || {
            let names = check_lease(
                &share,
                &leases,
                &journals,
                (id, lease, holder, request.fencing_token),
            )?;
            let (file, meta) = match share.open_root()?.open_file_for_write(&names) {
                Ok(Ok(opened)) => opened,
                Ok(Err(meta)) => {
                    check_version(&share, id, &meta, &request.base_version)?;
                    return Err(ShareError::Internal.into());
                }
                Err(e) => return Err(share.unreachable(id, &e).into()),
            };
            check_version(&share, id, &meta, &request.base_version)?;
            let mut written = written;
            let applied = written
                .as_mut()
                .and_then(|w| w.take())
                .filter(|w| w.base_version == request.base_version);
            let acknowledged = applied.as_ref().map(|w| &w.ranges);
            if acknowledged.unwrap_or(&Ranges::new()) != &stated {
                // Put back what was taken, so the client can still ask for it.
                if let (Some(slot), Some(w)) = (written.as_mut(), applied) {
                    **slot = Some(w);
                }
                return Err(WriteError::RangesMismatch);
            }
            let outcome = match &applied {
                Some(w) => {
                    let at = Target {
                        root: share.path.clone(),
                        names: names.clone(),
                    };
                    w.journal.commit(&w.ranges, &file, request.size, &at)
                }
                // Setting the length alone changes the file in one step, once
                // no failed commit is left to replay over it.
                None => journal::settle(&file)
                    .and_then(|()| file.set_len(request.size))
                    .and_then(|()| file.sync_all()),
            };
            outcome.map_err(|e| {
                error!("Failed to commit a write to node {}: {}", id, e);
                ShareError::Internal
            })?;
            drop(applied);
            info!(
                "User {:?} committed a write of {} bytes to node {} of share '{}'",
                username, request.size, id, share.name
            );
            Ok(share.describe(id, &names)?)
        })
        .await
    }
    .await;
    record_share_request(&state, &target.share, 0, result.is_ok());
    result.map(Json)
}

/// What a journal that could not be made or written answers.
fn journal_failed(e: std::io::Error) -> WriteError {
    error!("A write journal failed: {}", e);
    ShareError::Internal.into()
}

#[cfg(test)]
mod tests;
