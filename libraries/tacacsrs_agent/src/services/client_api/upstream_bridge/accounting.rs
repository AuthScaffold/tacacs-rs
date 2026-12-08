//! Accounting request execution for [`UpstreamBridge`].

use async_trait::async_trait;
use tacacsrs_protocol::operations::{
    AccountingOperation, AccountingOperationResponse, AccountingResponseStatus,
};
use tacacsrs_protocol::failure::ServiceError;
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::accounting::request::AccountingRequest;
use tacacsrs_protocol::exchange::FixedExchange;
use tacacsrs_protocol::enumerations::TacacsAccountingFlags;

use super::UpstreamBridge;
use super::routed::RoutedOperation;
use crate::upstream::{OperationKind, UpstreamConnection, UpstreamRequestError};

struct AccountingRoute;

#[async_trait]
impl RoutedOperation for AccountingRoute {
    type Request = AccountingOperation;
    type Exchange = AccountingExchange;
    type Response = AccountingOperationResponse;

    const NAME: &'static str = "accounting";
    const DISPLAY_NAME: &'static str = "Accounting";
    const OPERATION: OperationKind = OperationKind::Accounting;
    async fn send<Connection: UpstreamConnection + ?Sized>(
        connection: &Connection,
        exchange: &Self::Exchange,
        deadline: tacacsrs_networking::RequestDeadline,
        observation: &tacacsrs_networking::TransportObservation,
    ) -> Result<Self::Response, UpstreamRequestError> {
        let reply = connection
            .send_accounting_observed(exchange, deadline, observation)
            .await?;
        Ok(AccountingOperationResponse::from_reply(connection.server_address(), reply))
    }

    fn is_server_error(response: &Self::Response) -> bool {
        response.status == AccountingResponseStatus::Error
    }

    fn prepare(request: &Self::Request) -> Result<Self::Exchange, UpstreamRequestError> {
        request
            .exchange()
            .map_err(UpstreamRequestError::invalid_request)
    }

    fn contributes_operation_health(
        exchange: &Self::Exchange,
    ) -> Result<bool, UpstreamRequestError> {
        let body = AccountingRequest::validate_wire(exchange.request_body().as_bytes())
            .map_err(UpstreamRequestError::invalid_request)?;
        Ok(!body.flags.contains(TacacsAccountingFlags::WATCHDOG))
    }
}

impl<Connector: tacacsrs_networking::routed::EndpointConnector> UpstreamBridge<Connector>
where
    Connector::Connection: UpstreamConnection,
{
    /// Runs an accounting record through the normal client API policy.
    pub(crate) async fn execute_accounting_record(
        &self,
        request: AccountingRequest,
    ) -> Result<AccountingOperationResponse, ServiceError> {
        self.execute_preparing::<AccountingRoute>(move || {
            AccountingExchange::new(request).map_err(UpstreamRequestError::invalid_request)
        })
        .await
    }

    /// Runs one IPC accounting request against the selected TACACS+ server.
    ///
    /// The networking layer controls connection reuse and single-connection
    /// negotiation.
    pub(crate) async fn execute_accounting_request(
        &self,
        request: AccountingOperation,
    ) -> Result<AccountingOperationResponse, ServiceError> {
        self.execute_operation::<AccountingRoute>(request).await
    }
}
