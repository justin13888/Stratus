//! The node index: the ID of every entry a client has reached, by share,
//! parent and name, and each share's index epoch.
//!
//! Every function runs inside a transaction the caller holds, so a read of
//! the filesystem and the index change it implies commit together.
//!
//! A share is named by its index key: a configured share's name, or for
//! the home share `home/` and one user's home, which is its own tree
//! (`super::index_key`).

use std::fmt;
use std::str::FromStr;

use rusqlite::{OptionalExtension, Transaction, params};

/// An entry's ID: 128 random bits, written as 32 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; 16]);

impl NodeId {
    /// A new ID from the system's random source.
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        aws_lc_rs::rand::fill(&mut bytes).expect("the system random source is available");
        Self(bytes)
    }

    /// The ID's 16 bytes, as the state store keeps them.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The ID the state store kept as `blob`.
    pub fn from_blob(blob: Vec<u8>) -> rusqlite::Result<Self> {
        let bytes: [u8; 16] = blob.try_into().map_err(|blob: Vec<u8>| {
            rusqlite::Error::FromSqlConversionFailure(
                blob.len(),
                rusqlite::types::Type::Blob,
                "a node ID is 16 bytes".into(),
            )
        })?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({self})")
    }
}

/// The text is not 32 lowercase hex digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedId;

impl FromStr for NodeId {
    type Err = MalformedId;

    fn from_str(text: &str) -> Result<Self, MalformedId> {
        let text = text.as_bytes();
        if text.len() != 32 {
            return Err(MalformedId);
        }
        let digit = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(MalformedId),
        };
        let mut bytes = [0u8; 16];
        for (byte, pair) in bytes.iter_mut().zip(text.chunks_exact(2)) {
            *byte = digit(pair[0])? << 4 | digit(pair[1])?;
        }
        Ok(Self(bytes))
    }
}

/// An indexed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    /// The directory holding it; none for the share's root.
    pub parent: Option<NodeId>,
    /// Its name in that directory, as the filesystem stores it; empty for the
    /// share's root.
    pub name: Vec<u8>,
}

/// The current time in milliseconds since the Unix epoch.
fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The share's index epoch, starting it at the current time if the share has
/// none yet.
pub fn epoch(tx: &Transaction<'_>, share: &str) -> rusqlite::Result<u64> {
    tx.execute(
        "INSERT INTO node_epochs (share, epoch) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        params![share, now_millis()],
    )?;
    let epoch: i64 = tx.query_row(
        "SELECT epoch FROM node_epochs WHERE share = ?1",
        [share],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(epoch).unwrap_or_default())
}

/// Move the share's epoch forward: past where it was, and to at least the
/// current time.
fn advance_epoch(tx: &Transaction<'_>, share: &str) -> rusqlite::Result<()> {
    epoch(tx, share)?;
    tx.execute(
        "UPDATE node_epochs SET epoch = max(epoch + 1, ?2) WHERE share = ?1",
        params![share, now_millis()],
    )?;
    Ok(())
}

/// The ID of the share's root, indexing it if it is not yet.
pub fn root(tx: &Transaction<'_>, share: &str) -> rusqlite::Result<NodeId> {
    let found = tx
        .query_row(
            "SELECT id FROM nodes WHERE share = ?1 AND parent IS NULL",
            [share],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?;
    match found {
        Some(id) => NodeId::from_blob(id),
        None => {
            let id = NodeId::random();
            tx.execute(
                "INSERT INTO nodes (id, share, parent, name) VALUES (?1, ?2, NULL, x'')",
                params![id.0.as_slice(), share],
            )?;
            Ok(id)
        }
    }
}

/// The entry `id` names in the share, if it is indexed there.
pub fn get(tx: &Transaction<'_>, share: &str, id: NodeId) -> rusqlite::Result<Option<Node>> {
    tx.query_row(
        "SELECT parent, name FROM nodes WHERE id = ?1 AND share = ?2",
        params![id.0.as_slice(), share],
        |row| Ok((row.get::<_, Option<Vec<u8>>>(0)?, row.get::<_, Vec<u8>>(1)?)),
    )
    .optional()?
    .map(|(parent, name)| {
        Ok(Node {
            id,
            parent: parent.map(NodeId::from_blob).transpose()?,
            name,
        })
    })
    .transpose()
}

/// The names leading from the share's root to `id`, root first and the root
/// itself left out, if `id` is indexed in the share.
pub fn path(
    tx: &Transaction<'_>,
    share: &str,
    id: NodeId,
) -> rusqlite::Result<Option<Vec<Vec<u8>>>> {
    let mut names = Vec::new();
    let mut next = Some(id);
    while let Some(id) = next {
        let Some(node) = get(tx, share, id)? else {
            return Ok(None);
        };
        if node.parent.is_some() {
            names.push(node.name);
        }
        next = node.parent;
    }
    names.reverse();
    Ok(Some(names))
}

/// The directories holding `id`, nearest first and the share's root last, if
/// `id` is indexed in the share.
pub fn ancestors(
    tx: &Transaction<'_>,
    share: &str,
    id: NodeId,
) -> rusqlite::Result<Option<Vec<NodeId>>> {
    let Some(node) = get(tx, share, id)? else {
        return Ok(None);
    };
    let mut ancestors = Vec::new();
    let mut next = node.parent;
    while let Some(id) = next {
        let Some(node) = get(tx, share, id)? else {
            return Ok(None);
        };
        ancestors.push(id);
        next = node.parent;
    }
    Ok(Some(ancestors))
}

/// The ID of the entry `name` in the directory `parent`, if it is indexed.
pub fn find_child(
    tx: &Transaction<'_>,
    parent: NodeId,
    name: &[u8],
) -> rusqlite::Result<Option<NodeId>> {
    tx.query_row(
        "SELECT id FROM nodes WHERE parent = ?1 AND name = ?2",
        params![parent.0.as_slice(), name],
        |row| row.get::<_, Vec<u8>>(0),
    )
    .optional()?
    .map(NodeId::from_blob)
    .transpose()
}

/// The ID of the entry `name` in the directory `parent` of the share,
/// indexing it if it is not yet. `name` must be one the name policy accepts.
pub fn child(
    tx: &Transaction<'_>,
    share: &str,
    parent: NodeId,
    name: &[u8],
) -> rusqlite::Result<NodeId> {
    if let Some(id) = find_child(tx, parent, name)? {
        return Ok(id);
    }
    let id = NodeId::random();
    tx.execute(
        "INSERT INTO nodes (id, share, parent, name) VALUES (?1, ?2, ?3, ?4)",
        params![id.0.as_slice(), share, parent.0.as_slice(), name],
    )?;
    Ok(id)
}

/// Bring the index of the directory `parent` in line with `names`, everything
/// it now holds: retire each indexed child it no longer holds, and return the
/// ID of each name, in order, indexing those that are new.
pub fn sync_children(
    tx: &Transaction<'_>,
    share: &str,
    parent: NodeId,
    names: &[&[u8]],
) -> rusqlite::Result<Vec<NodeId>> {
    let indexed: Vec<(NodeId, Vec<u8>)> = {
        let mut stmt = tx.prepare("SELECT id, name FROM nodes WHERE parent = ?1")?;
        stmt.query_map([parent.0.as_slice()], |row| {
            Ok((NodeId::from_blob(row.get(0)?)?, row.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?
    };
    let held: std::collections::HashSet<&[u8]> = names.iter().copied().collect();
    let mut retired = false;
    for (id, name) in &indexed {
        if !held.contains(name.as_slice()) {
            tx.execute("DELETE FROM nodes WHERE id = ?1", [id.0.as_slice()])?;
            retired = true;
        }
    }
    if retired {
        advance_epoch(tx, share)?;
    }
    names
        .iter()
        .map(|name| child(tx, share, parent, name))
        .collect()
}

/// Record that the entry `id` was moved into the directory `parent` as
/// `name`, so it keeps its ID, and so does everything under it. An ID still
/// indexed under that name is retired: the move found nothing there.
pub fn rename(
    tx: &Transaction<'_>,
    share: &str,
    id: NodeId,
    parent: NodeId,
    name: &[u8],
) -> rusqlite::Result<()> {
    if let Some(stale) = find_child(tx, parent, name)?
        && stale != id
    {
        retire(tx, share, stale)?;
    }
    tx.execute(
        "UPDATE nodes SET parent = ?3, name = ?4 WHERE id = ?1 AND share = ?2",
        params![id.0.as_slice(), share, parent.0.as_slice(), name],
    )?;
    Ok(())
}

/// Retire `id` and every entry under it: their IDs become unknown, and the
/// share's epoch moves forward. Retiring an ID that is not indexed does
/// nothing.
pub fn retire(tx: &Transaction<'_>, share: &str, id: NodeId) -> rusqlite::Result<()> {
    let deleted = tx.execute(
        "DELETE FROM nodes WHERE id = ?1 AND share = ?2",
        params![id.0.as_slice(), share],
    )?;
    if deleted > 0 {
        advance_epoch(tx, share)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("stratus.db")).unwrap();
        (dir, store)
    }

    #[test]
    fn test_ids_round_trip_as_hex_and_refuse_anything_else() {
        let id = NodeId::random();
        let text = id.to_string();
        assert_eq!(text.len(), 32);
        assert_eq!(text.parse::<NodeId>(), Ok(id));
        assert_ne!(NodeId::random(), id);
        for bad in [
            "",
            "00",
            &"0".repeat(31),
            &"0".repeat(33),
            &"A".repeat(32),
            &"g".repeat(32),
            &format!("{}+", "0".repeat(31)),
        ] {
            assert_eq!(bad.parse::<NodeId>(), Err(MalformedId), "{bad:?}");
        }
    }

    #[test]
    fn test_root_and_children_keep_their_ids() {
        let (_dir, store) = store();
        let (root, docs, readme) = store
            .transaction(|tx| {
                let root = root(tx, "s")?;
                let docs = child(tx, "s", root, b"docs")?;
                let readme = child(tx, "s", docs, b"readme.md")?;
                Ok((root, docs, readme))
            })
            .unwrap();
        store
            .transaction(|tx| {
                assert_eq!(super::root(tx, "s")?, root);
                assert_ne!(super::root(tx, "other")?, root);
                assert_eq!(child(tx, "s", root, b"docs")?, docs);
                assert_eq!(find_child(tx, docs, b"readme.md")?, Some(readme));
                assert_eq!(find_child(tx, docs, b"README.md")?, None);
                assert_eq!(
                    path(tx, "s", readme)?,
                    Some(vec![b"docs".to_vec(), b"readme.md".to_vec()])
                );
                assert_eq!(path(tx, "s", root)?, Some(vec![]));
                // An ID is only known in its own share.
                assert_eq!(path(tx, "other", readme)?, None);
                assert_eq!(get(tx, "s", NodeId::random())?, None);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn test_sync_retires_what_is_gone_and_moves_the_epoch() {
        let (_dir, store) = store();
        store
            .transaction(|tx| {
                let root = root(tx, "s")?;
                let before = epoch(tx, "s")?;
                let ids = sync_children(tx, "s", root, &[b"a", b"b"])?;
                let nested = child(tx, "s", ids[1], b"inner")?;
                // Indexing new entries retires nothing.
                assert_eq!(epoch(tx, "s")?, before);

                let again = sync_children(tx, "s", root, &[b"a", b"c"])?;
                assert_eq!(again[0], ids[0]);
                assert_ne!(again[1], ids[1]);
                assert_eq!(get(tx, "s", ids[1])?, None);
                assert_eq!(get(tx, "s", nested)?, None, "the subtree went with it");
                let after = epoch(tx, "s")?;
                assert!(after > before);

                retire(tx, "s", again[1])?;
                assert!(epoch(tx, "s")? > after);
                let unchanged = epoch(tx, "s")?;
                retire(tx, "s", NodeId::random())?;
                assert_eq!(epoch(tx, "s")?, unchanged);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn test_a_renamed_entry_keeps_its_id_and_its_subtree() {
        let (_dir, store) = store();
        store
            .transaction(|tx| {
                let root = root(tx, "s")?;
                let a = child(tx, "s", root, b"a")?;
                let inner = child(tx, "s", a, b"inner")?;
                let b = child(tx, "s", root, b"b")?;
                let stale = child(tx, "s", b, b"moved")?;
                let before = epoch(tx, "s")?;

                rename(tx, "s", a, b, b"moved")?;
                assert_eq!(
                    path(tx, "s", inner)?,
                    Some(vec![b"b".to_vec(), b"moved".to_vec(), b"inner".to_vec()])
                );
                assert_eq!(find_child(tx, root, b"a")?, None);
                assert_eq!(find_child(tx, b, b"moved")?, Some(a));
                // The ID left under the name is retired, and only it.
                assert_eq!(get(tx, "s", stale)?, None);
                assert!(epoch(tx, "s")? > before);
                let after = epoch(tx, "s")?;
                rename(tx, "s", a, root, b"a")?;
                assert_eq!(epoch(tx, "s")?, after, "nothing was retired");
                Ok(())
            })
            .unwrap();
    }

    /// A share indexed for the first time starts at the current time, so an
    /// index rebuilt from nothing never repeats an epoch a client saw.
    #[test]
    fn test_a_new_epoch_starts_at_the_current_time() {
        let (_dir, store) = store();
        let before = u64::try_from(now_millis()).unwrap();
        let epoch = store.transaction(|tx| epoch(tx, "s")).unwrap();
        assert!(epoch >= before);
    }
}
