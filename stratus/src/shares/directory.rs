use kynos::Schema;
use serde::Serialize;

/// What a directory entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Schema, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
}
