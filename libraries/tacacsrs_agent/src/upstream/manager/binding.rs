//! Adapts networking bindings to source metadata and service health.

use std::sync::Arc;
use tacacsrs_networking::routed::EndpointConnector;

use super::{BoundServer, RoutingLease, UpstreamManager};
#[cfg(test)]
use crate::config::{PolicyService, PreparedProxyPolicy};
#[cfg(test)]
use crate::upstream::OperationKind;

impl<Connector: EndpointConnector> UpstreamManager<Connector> {
    #[cfg(test)]
    pub(crate) async fn bind_server_for_new_session(
        &self,
    ) -> anyhow::Result<BoundServer<Connector>> {
        self.bind_server_for_operation(OperationKind::Authentication)
            .await
    }

    #[cfg(test)]
    pub(in crate::upstream) async fn bind_server_for_operation(
        &self,
        operation: OperationKind,
    ) -> anyhow::Result<BoundServer<Connector>> {
        self.bind_request(&self.capture_request(PolicyService::ClientApi, operation))
            .await
    }

    #[cfg(test)]
    pub(crate) async fn bind_proxy_server_for_new_session(
        &self,
        operation: OperationKind,
    ) -> anyhow::Result<(BoundServer<Connector>, PreparedProxyPolicy)> {
        let lease = self.capture_request(PolicyService::TacacsProxy, operation);
        let bound = self.bind_request(&lease).await?;
        Ok((bound, lease.runtime.proxy_downstream_obfuscation.clone()))
    }

    pub(in crate::upstream) async fn bind_request(
        &self,
        lease: &RoutingLease<Connector>,
    ) -> anyhow::Result<BoundServer<Connector>> {
        let runtime = &lease.runtime;
        anyhow::ensure!(
            runtime.credential_lifetime.is_valid(),
            "Credential validity expired before request binding"
        );
        let client = &runtime.server_set.client;
        if client.eligible_count(lease.operation) == 0 {
            anyhow::bail!(
                "No configured TACACS+ server supports {}; waiting for initial configuration",
                lease.operation.name()
            );
        }
        let observation = self
            .publication
            .begin_attempt(runtime.availability_generation);
        // Eligibility may have changed while this request waited for the FIFO head.
        if !lease.request.has_untried() {
            return Err(crate::upstream::AdmissionError::Unavailable {
                operation: lease.operation,
            }
            .into());
        }
        let probe = lease
            .request
            .bind(runtime.runtime_policy.failover_recovery_interval());
        match runtime
            .admission
            .dispatch(lease.operation, lease.deadline(), probe)
            .await
        {
            Ok(binding) => {
                anyhow::ensure!(
                    runtime.credential_lifetime.is_valid(),
                    "Credential validity expired during request binding"
                );
                self.publication.available(observation);
                Ok(BoundServer {
                    prepared: Arc::clone(&runtime.server_set.servers[binding.index()]),
                    #[cfg(test)]
                    index: binding.index(),
                    binding,
                })
            }
            Err(error) => {
                let (category, _) = crate::upstream::classify_binding_failure(&error);
                if category == tacacsrs_protocol::failure::FailureCategory::Unavailable {
                    self.publication.unavailable(observation);
                }
                Err(error)
            }
        }
    }
}
