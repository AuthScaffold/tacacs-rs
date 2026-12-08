//! PAP authentication execution for [`UpstreamBridge`].

use async_trait::async_trait;
use tacacsrs_protocol::operations::{
    AuthenticationResponseStatus, PapAuthenticationOperation, PapAuthenticationOperationResponse,
};
use tacacsrs_protocol::failure::ServiceError;
use tacacsrs_protocol::exchange::authentication::PapAuthenticationExchange;

use super::UpstreamBridge;
use super::routed::RoutedOperation;
use crate::upstream::{OperationKind, UpstreamConnection, UpstreamRequestError};

struct PapAuthenticationRoute;

#[async_trait]
impl RoutedOperation for PapAuthenticationRoute {
    type Request = PapAuthenticationOperation;
    type Exchange = PapAuthenticationExchange;
    type Response = PapAuthenticationOperationResponse;

    const NAME: &'static str = "PAP authentication";
    const DISPLAY_NAME: &'static str = "PAP authentication";
    const OPERATION: OperationKind = OperationKind::Authentication;
    async fn send<Connection: UpstreamConnection + ?Sized>(
        connection: &Connection,
        exchange: &Self::Exchange,
        deadline: tacacsrs_networking::RequestDeadline,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<Self::Response, UpstreamRequestError> {
        let reply = connection
            .authenticate_pap_observed(exchange, deadline, observation)
            .await?;
        PapAuthenticationOperationResponse::from_reply(connection.server_address(), reply)
            .map_err(UpstreamRequestError::outcome_unknown)
    }

    fn is_server_error(response: &Self::Response) -> bool {
        response.status == AuthenticationResponseStatus::Error
    }

    fn prepare(request: &Self::Request) -> Result<Self::Exchange, UpstreamRequestError> {
        request
            .exchange()
            .map_err(UpstreamRequestError::invalid_request)
    }
}

impl<Connector: tacacsrs_networking::routed::EndpointConnector> UpstreamBridge<Connector>
where
    Connector::Connection: UpstreamConnection,
{
    pub(crate) async fn execute_pap_authentication_request(
        &self,
        request: PapAuthenticationOperation,
    ) -> Result<PapAuthenticationOperationResponse, ServiceError> {
        self.execute_operation::<PapAuthenticationRoute>(request)
            .await
    }
}
