//! Opening entries of a share by their names, never leaving the share.
//!
//! The node API (`shares::nodes`) reaches an entry by the names the node
//! index holds for it. Each name is one component the name policy accepted,
//! which is the first guard. Every open here is the second: it is an
//! `openat2` relative to the share's root with `RESOLVE_BENEATH` and
//! `RESOLVE_NO_SYMLINKS`, so the kernel refuses a path that would climb out
//! of the root or pass through a symlink anywhere, the last component
//! included, whatever a concurrent writer swapped in.
//!
//! Every call blocks: run it off the async runtime's worker threads.

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, ResolveFlags, Stat};

/// How every open below resolves its path.
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS);

/// What an entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    /// A symlink, device, FIFO or socket: never served.
    Other,
}

/// What the filesystem says of an entry, from one `stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    /// Its size in bytes.
    pub size: u64,
    /// When its contents last changed, in seconds since the Unix epoch, if
    /// that is after the epoch.
    pub modified: Option<u64>,
    /// Changes whenever the entry's contents or metadata change, or the entry
    /// is replaced by another under the same name.
    pub version: String,
}

impl Meta {
    fn of(stat: &Stat) -> Self {
        let kind = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Directory,
            _ => Kind::Other,
        };
        let size = u64::try_from(stat.st_size).unwrap_or_default();
        Self {
            kind,
            size,
            modified: u64::try_from(stat.st_mtime).ok(),
            // The inode tells a replaced entry from the one it replaced; the
            // change time moves with every write and metadata change, even
            // one that sets the modification time back.
            version: format!(
                "{:x}.{:x}.{:x}.{:x}.{:x}",
                stat.st_ino, stat.st_mtime, stat.st_mtime_nsec, stat.st_ctime, stat.st_ctime_nsec,
            ),
        }
    }
}

/// One entry of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name, as the filesystem stores it.
    pub name: Vec<u8>,
    pub meta: Meta,
}

/// Whether `error` means the path names nothing the share serves: it is
/// missing, passes through something other than a directory, or reaches a
/// symlink or a way out of the share.
pub fn is_gone(error: &io::Error) -> bool {
    matches!(
        rustix::io::Errno::from_io_error(error),
        Some(
            rustix::io::Errno::NOENT
                | rustix::io::Errno::NOTDIR
                | rustix::io::Errno::LOOP
                | rustix::io::Errno::XDEV
        )
    )
}

/// A share's root directory, opened.
#[derive(Debug)]
pub struct Root(OwnedFd);

impl Root {
    /// Open the share's root at `path`.
    pub fn open(path: &Path) -> io::Result<Self> {
        let fd = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self(fd))
    }

    /// Open the entry `names` leads to from the root, the root itself where
    /// `names` is empty.
    fn open_at(&self, names: &[Vec<u8>], flags: OFlags) -> io::Result<OwnedFd> {
        let mut path = Vec::new();
        for name in names {
            // The index only holds names the policy accepted; this is the
            // check that a `/` or an empty name cannot change what is opened
            // regardless.
            if name.is_empty() || name.contains(&b'/') || name.contains(&0) {
                return Err(io::Error::from(rustix::io::Errno::INVAL));
            }
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        if path.is_empty() {
            path.push(b'.');
        }
        Ok(rustix::fs::openat2(
            &self.0,
            OsStr::from_bytes(&path),
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            RESOLVE,
        )?)
    }

    /// What the filesystem says of the entry `names` leads to.
    pub fn stat(&self, names: &[Vec<u8>]) -> io::Result<Meta> {
        let fd = self.open_at(names, OFlags::PATH)?;
        Ok(Meta::of(&rustix::fs::fstat(&fd)?))
    }

    /// Open the regular file `names` leads to for reading, with what the
    /// filesystem says of the file opened. Anything else is refused with
    /// `Ok(Err(meta))`, before a byte of it is read.
    pub fn open_file(&self, names: &[Vec<u8>]) -> io::Result<Result<(std::fs::File, Meta), Meta>> {
        // Non-blocking, so opening a FIFO cannot wait for a writer; it has no
        // effect on a regular file.
        let fd = self.open_at(names, OFlags::RDONLY | OFlags::NONBLOCK)?;
        let meta = Meta::of(&rustix::fs::fstat(&fd)?);
        if meta.kind != Kind::File {
            return Ok(Err(meta));
        }
        let file = std::fs::File::from(fd);
        // Reads go through tokio's blocking pool, so the descriptor is put
        // back in blocking mode.
        rustix::fs::fcntl_setfl(&file, OFlags::empty())?;
        Ok(Ok((file, meta)))
    }

    /// Open the regular file `names` leads to for writing, without truncating
    /// it, with what the filesystem says of the file opened. Anything else is
    /// refused with `Ok(Err(meta))`, before a byte of it is written.
    pub fn open_file_for_write(
        &self,
        names: &[Vec<u8>],
    ) -> io::Result<Result<(std::fs::File, Meta), Meta>> {
        // Opening a FIFO for writing without blocking fails rather than wait
        // for a reader; `stat` tells what it was.
        let fd = match self.open_at(names, OFlags::WRONLY | OFlags::NONBLOCK) {
            Ok(fd) => fd,
            Err(e)
                if matches!(
                    rustix::io::Errno::from_io_error(&e),
                    Some(rustix::io::Errno::NXIO | rustix::io::Errno::ISDIR)
                ) =>
            {
                return self.stat(names).map(Err);
            }
            Err(e) => return Err(e),
        };
        let meta = Meta::of(&rustix::fs::fstat(&fd)?);
        if meta.kind != Kind::File {
            return Ok(Err(meta));
        }
        let file = std::fs::File::from(fd);
        rustix::fs::fcntl_setfl(&file, OFlags::empty())?;
        Ok(Ok((file, meta)))
    }

    /// Create the entry `name`, of `kind`, in the directory `parent` leads
    /// to, with the mode adoption keeps (`adopt::FILE_MODE` or
    /// `adopt::DIR_MODE`) narrowed by the process's umask, and say what the
    /// filesystem says of it.
    ///
    /// Never replaces anything: an entry already holding the name fails with
    /// `EEXIST`. `parent` naming something other than a directory fails with
    /// `ENOTDIR`. `kind` is [`Kind::File`] or [`Kind::Directory`].
    pub fn create(&self, parent: &[Vec<u8>], name: &[u8], kind: Kind) -> io::Result<Meta> {
        if name.is_empty()
            || name.contains(&b'/')
            || name.contains(&0)
            || name == b"."
            || name == b".."
        {
            return Err(io::Error::from(rustix::io::Errno::INVAL));
        }
        let dir = self.open_at(parent, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let name = OsStr::from_bytes(name);
        match kind {
            Kind::File => {
                let fd = rustix::fs::openat(
                    &dir,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(crate::adopt::FILE_MODE),
                )?;
                Ok(Meta::of(&rustix::fs::fstat(&fd)?))
            }
            Kind::Directory => {
                rustix::fs::mkdirat(&dir, name, Mode::from_raw_mode(crate::adopt::DIR_MODE))?;
                Ok(Meta::of(&rustix::fs::statat(
                    &dir,
                    name,
                    AtFlags::SYMLINK_NOFOLLOW,
                )?))
            }
            Kind::Other => Err(io::Error::from(rustix::io::Errno::INVAL)),
        }
    }

    /// The entries of the directory `names` leads to, with what the
    /// filesystem says of each, or `Ok(Err(meta))` where it is not a
    /// directory.
    pub fn read_dir(&self, names: &[Vec<u8>]) -> io::Result<Result<(Meta, Vec<Entry>), Meta>> {
        let fd = match self.open_at(names, OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(fd) => fd,
            Err(e) if rustix::io::Errno::from_io_error(&e) == Some(rustix::io::Errno::NOTDIR) => {
                return self.stat(names).map(Err);
            }
            Err(e) => return Err(e),
        };
        let meta = Meta::of(&rustix::fs::fstat(&fd)?);
        let mut entries = Vec::new();
        for entry in Dir::read_from(fd.as_fd())? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            // An entry removed between the read and the stat is left out, as
            // if the read had come after it.
            let stat = match rustix::fs::statat(&fd, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(rustix::io::Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            entries.push(Entry {
                name: name.to_vec(),
                meta: Meta::of(&stat),
            });
        }
        Ok(Ok((meta, entries)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(path: &str) -> Vec<Vec<u8>> {
        path.split('/')
            .filter(|n| !n.is_empty())
            .map(|n| n.as_bytes().to_vec())
            .collect()
    }

    /// A share with a file, a directory, and symlinks inside and out of it.
    fn fixture() -> (tempfile::TempDir, tempfile::TempDir, Root) {
        let share = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "outside").unwrap();
        std::fs::create_dir(share.path().join("dir")).unwrap();
        std::fs::write(share.path().join("dir/file"), "inside").unwrap();
        std::os::unix::fs::symlink(outside.path(), share.path().join("escape")).unwrap();
        std::os::unix::fs::symlink("dir", share.path().join("inner")).unwrap();
        std::os::unix::fs::symlink("dir/file", share.path().join("file_link")).unwrap();
        let root = Root::open(share.path()).unwrap();
        (share, outside, root)
    }

    #[test]
    fn test_reaches_what_is_inside() {
        let (_share, _outside, root) = fixture();
        assert_eq!(root.stat(&[]).unwrap().kind, Kind::Directory);
        let meta = root.stat(&names("dir/file")).unwrap();
        assert_eq!((meta.kind, meta.size), (Kind::File, 6));
        let (mut file, _) = root.open_file(&names("dir/file")).unwrap().unwrap();
        let mut read = String::new();
        std::io::Read::read_to_string(&mut file, &mut read).unwrap();
        assert_eq!(read, "inside");

        let (_, mut entries) = root.read_dir(&[]).unwrap().unwrap();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let listed: Vec<_> = entries
            .iter()
            .map(|e| (e.name.as_slice(), e.meta.kind))
            .collect();
        assert_eq!(
            listed,
            [
                (&b"dir"[..], Kind::Directory),
                (b"escape", Kind::Other),
                (b"file_link", Kind::Other),
                (b"inner", Kind::Other),
            ]
        );
    }

    /// No symlink is followed, wherever it is in the path, and nothing
    /// outside the root is reached.
    #[test]
    fn test_refuses_symlinks_and_escapes() {
        let (_share, _outside, root) = fixture();
        for path in ["escape/secret", "inner/file"] {
            let error = root.stat(&names(path)).unwrap_err();
            assert!(is_gone(&error), "{path}: {error}");
            let error = root.open_file(&names(path)).unwrap_err();
            assert!(is_gone(&error), "{path}: {error}");
        }
        // A symlink as the last component is described as itself, and never
        // opened.
        for path in ["escape", "file_link", "inner"] {
            assert_eq!(root.stat(&names(path)).unwrap().kind, Kind::Other, "{path}");
            let error = root.open_file(&names(path)).unwrap_err();
            assert!(is_gone(&error), "{path}: {error}");
            let not_dir = root.read_dir(&names(path)).unwrap().unwrap_err();
            assert_eq!(not_dir.kind, Kind::Other, "{path}");
        }
        for bad in [
            vec![b"..".to_vec()],
            vec![b"dir".to_vec(), b"..".to_vec(), b"..".to_vec()],
        ] {
            assert!(root.stat(&bad).is_err(), "{bad:?}");
        }
        for bad in [
            vec![b"dir/file".to_vec()],
            vec![Vec::new()],
            vec![b"a\0".to_vec()],
        ] {
            assert!(root.stat(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn test_wrong_kinds_are_told_apart() {
        let (_share, _outside, root) = fixture();
        let not_dir = root.read_dir(&names("dir/file")).unwrap().unwrap_err();
        assert_eq!(not_dir.kind, Kind::File);
        let not_file = root.open_file(&names("dir")).unwrap().unwrap_err();
        assert_eq!(not_file.kind, Kind::Directory);
        assert!(is_gone(&root.stat(&names("missing")).unwrap_err()));
    }

    /// Entries are created only inside, never over anything, and never
    /// through a symlink.
    #[test]
    fn test_creates_entries_inside_only() {
        let (share, outside, root) = fixture();
        let file = root.create(&names("dir"), b"new", Kind::File).unwrap();
        assert_eq!((file.kind, file.size), (Kind::File, 0));
        let dir = root.create(&[], b"sub", Kind::Directory).unwrap();
        assert_eq!(dir.kind, Kind::Directory);
        assert!(share.path().join("dir/new").is_file());
        assert!(share.path().join("sub").is_dir());
        // The modes adoption keeps, or narrower where the umask says so.
        let mode = |path: &str| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(share.path().join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("dir/new") & !crate::adopt::FILE_MODE, 0);
        assert_eq!(mode("sub") & !crate::adopt::DIR_MODE, 0);

        for (parent, name) in [("", "dir"), ("dir", "file"), ("", "escape")] {
            let error = root
                .create(&names(parent), name.as_bytes(), Kind::File)
                .unwrap_err();
            assert_eq!(
                rustix::io::Errno::from_io_error(&error),
                Some(rustix::io::Errno::EXIST),
                "{parent}/{name}"
            );
        }
        for parent in ["escape", "inner", "dir/file"] {
            let error = root.create(&names(parent), b"x", Kind::File).unwrap_err();
            assert!(is_gone(&error), "{parent}: {error}");
        }
        for bad in [&b".."[..], b".", b"a/b", b""] {
            assert!(root.create(&[], bad, Kind::File).is_err(), "{bad:?}");
        }
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 1);
    }

    /// Only a regular file is opened for writing, and opening it keeps what
    /// it holds.
    #[test]
    fn test_opens_only_files_for_writing() {
        let (share, _outside, root) = fixture();
        let (file, meta) = root
            .open_file_for_write(&names("dir/file"))
            .unwrap()
            .unwrap();
        assert_eq!(meta.size, 6);
        drop(file);
        assert_eq!(
            std::fs::read_to_string(share.path().join("dir/file")).unwrap(),
            "inside"
        );
        let not_file = root
            .open_file_for_write(&names("dir"))
            .unwrap()
            .unwrap_err();
        assert_eq!(not_file.kind, Kind::Directory);
        for path in ["escape", "file_link", "inner/file"] {
            let error = root.open_file_for_write(&names(path)).unwrap_err();
            assert!(is_gone(&error), "{path}: {error}");
        }
    }

    /// A write changes the version; a read does not.
    #[test]
    fn test_version_follows_changes() {
        let (share, _outside, root) = fixture();
        let before = root.stat(&names("dir/file")).unwrap().version;
        assert_eq!(root.stat(&names("dir/file")).unwrap().version, before);
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(share.path().join("dir/file"), "changed").unwrap();
        assert_ne!(root.stat(&names("dir/file")).unwrap().version, before);
    }
}
