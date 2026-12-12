use std::collections::HashMap;
use std::sync::Arc;

use crate::config::Share;
use crate::db::Store;
use crate::leases::Leases;
use crate::shares::nodes::feed::Feeds;
use crate::vfs::Vfs;

#[derive(Clone)]
pub struct ShareState<V: Vfs> {
    pub shares: Arc<HashMap<String, Share>>,
    pub vfs: V,
    /// The state store, which holds the shares' grants
    pub store: Arc<Store>,
    /// Each share's change feed.
    pub feeds: Feeds,
    /// The leases on the shares' entries, which last only as long as this
    /// state does.
    pub leases: Leases,
}

impl<V: Vfs> ShareState<V> {
    pub fn new(shares: HashMap<String, Share>, vfs: V, store: Arc<Store>) -> Self {
        Self {
            feeds: Feeds::new(shares.keys()),
            shares: Arc::new(shares),
            vfs,
            leases: Leases::new(store.clone()),
            store,
        }
    }
}
