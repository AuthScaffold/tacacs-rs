//! SONiC ConfigDB source registration for [`ServiceCollection`].

use std::sync::Arc;

use tacacsrs_composition::ServiceCollection;
use tacacsrs_config::local_services::LocalServicesPatch;
use tacacsrs_provider::SourceBundle;

use crate::{SonicConfigDb, SonicConnection};

/// Configures the datastore, credentials, and bootstrap local services for
/// SONiC ConfigDB.
///
/// [`Self::register`] does not read ConfigDB at startup. It registers a
/// [`SourceBundle`] containing:
///
/// - a [`SonicConfigDb`] datastore that reads `TACPLUS_AGENT`
///   alongside each configuration candidate
/// - the SONiC [`CredentialProvider`](tacacsrs_provider::CredentialProvider)
/// - the bootstrap SONiC [`LocalServices`](tacacsrs_config::tacacsrs::LocalServices)
///   with the host listener patch and without a proxy endpoint
///
/// The client API and health endpoints serve immediately while the proxy
/// listener waits in `Pending` until a valid snapshot supplies its settings.
pub struct SonicSource {
    connection: SonicConnection,
    listener_patch: LocalServicesPatch,
}

impl SonicSource {
    /// Creates a source configuration for `connection`.
    #[must_use]
    pub fn new(connection: SonicConnection) -> Self {
        Self {
            connection,
            listener_patch: LocalServicesPatch::default(),
        }
    }

    /// Overrides the Client API socket path or permissions at bootstrap and reload.
    ///
    /// # Errors
    /// Returns an error for invalid socket settings or other listener overrides.
    pub fn with_listener_patch(mut self, patch: LocalServicesPatch) -> anyhow::Result<Self> {
        crate::mapping::bootstrap_services(&patch)?;
        self.listener_patch = patch;
        Ok(self)
    }

    /// Builds the [`SourceBundle`] without connecting to ConfigDB.
    ///
    /// # Errors
    /// Returns an error when the listener patch cannot produce valid bootstrap
    /// local services.
    pub fn into_source_bundle(self) -> anyhow::Result<SourceBundle> {
        let local_services = crate::mapping::bootstrap_services(&self.listener_patch)?;
        let credentials = crate::credentials(&self.connection);
        let datastore =
            Arc::new(SonicConfigDb::with_listener_patch(self.connection, self.listener_patch));
        Ok(SourceBundle {
            datastore,
            credentials,
            local_services,
        })
    }

    /// Registers the SONiC [`SourceBundle`] in `services`.
    ///
    /// # Errors
    /// Returns the errors of [`Self::into_source_bundle`].
    pub fn register(self, services: &mut ServiceCollection) -> anyhow::Result<()> {
        services.add_instance(self.into_source_bundle()?);
        Ok(())
    }
}
