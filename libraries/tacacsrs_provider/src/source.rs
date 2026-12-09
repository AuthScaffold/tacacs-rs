//! Canonical inputs prepared by a configuration source provider.

use std::fmt;
use std::sync::Arc;

use tacacsrs_config::source::ConfigDatastore;
use tacacsrs_config::tacacsrs::LocalServices;

use crate::CredentialProvider;

/// Source capabilities consumed by one agent runtime.
#[derive(Clone)]
pub struct SourceBundle {
    /// Canonical configuration datastore and its observation owner.
    pub datastore: Arc<dyn ConfigDatastore>,
    /// Credentials and optional change notifications.
    pub credentials: CredentialProvider,
    /// Bootstrap local listener configuration.
    ///
    /// A datastore change that contains local services replaces this value at
    /// runtime.
    pub local_services: LocalServices,
}

impl fmt::Debug for SourceBundle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SourceBundle")
            .field("datastore", &self.datastore.label())
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}
