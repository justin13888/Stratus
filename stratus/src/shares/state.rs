use std::collections::HashMap;
use std::sync::Arc;

use crate::config::Share;
use crate::vfs::Vfs;

#[derive(Clone)]
pub struct ShareState<V: Vfs> {
    pub shares: Arc<HashMap<String, Share>>,
    pub vfs: V,
}

impl<V: Vfs> ShareState<V> {
    pub fn new(shares: HashMap<String, Share>, vfs: V) -> Self {
        Self {
            shares: Arc::new(shares),
            vfs,
        }
    }
}
