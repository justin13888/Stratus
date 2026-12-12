use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::config::ShareConfig;
use crate::vfs::Vfs;

#[derive(Clone)]
pub struct ShareState<V: Vfs> {
    pub shares: Arc<HashMap<String, ShareConfig>>,
    pub vfs: V,
    /// Per-share connection semaphores, present only when max_connections is configured.
    pub semaphores: Arc<HashMap<String, Arc<Semaphore>>>,
}

impl<V: Vfs> ShareState<V> {
    pub fn new(shares: HashMap<String, ShareConfig>, vfs: V) -> Self {
        let semaphores = shares
            .iter()
            .filter_map(|(name, cfg)| {
                cfg.max_connections
                    .map(|n| (name.clone(), Arc::new(Semaphore::new(n))))
            })
            .collect::<HashMap<_, _>>();
        Self {
            shares: Arc::new(shares),
            vfs,
            semaphores: Arc::new(semaphores),
        }
    }

    /// Wait for a slot under the share's connection limit, if it has one.
    ///
    /// The permit is held for as long as the returned value lives.
    pub async fn admit(&self, share_name: &str) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let semaphore = self.semaphores.get(share_name)?;
        Some(
            Arc::clone(semaphore)
                .acquire_owned()
                .await
                .expect("share semaphores are never closed"),
        )
    }
}
