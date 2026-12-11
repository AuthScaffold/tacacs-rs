use std::sync::Arc;
use std::vec;

use tacacsrs_config::{TacacsPlusServerBuilder, TacacsPlusServerType};
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::accounting::request::AccountingRequest;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingFlags, TacacsAuthenticationMethod, TacacsAuthenticationService,
    TacacsAuthenticationType,
};
use tacacsrs_config::prepare::PrepareOptions;
use tacacsrs_networking::{TacacsClient};
use tokio::task::JoinHandle;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[cfg(tokio_unstable)]
    console_subscriber::init();

    #[cfg(not(tokio_unstable))]
    let _log_guard = tacacsrs_logging::install_stderr(&tacacsrs_logging::ProcessLogConfig::new(
        "multiple_transactions",
        "error",
    ))
    .ok();

    let server = TacacsPlusServerBuilder::new(
        "multiple-transactions-example",
        TacacsPlusServerType::ACCOUNTING,
        "tacacsserver.local",
        49,
    )
    .with_shared_secret("tac_plus_key")
    .build();
    let connection = Arc::new(
        TacacsClient::connect_prepared(tacacsrs_config::prepare::prepare_endpoint(
            &server,
            PrepareOptions::default(),
        )?)
        .await?,
    );
    let session_count = 100_000;

    let handles: Vec<JoinHandle<anyhow::Result<()>>> = (0..session_count)
        .map(|_| {
            let connection = Arc::clone(&connection);
            tokio::spawn(async move { send_test_request(&connection).await })
        })
        .collect();

    for handle in handles {
        handle.await??;
    }

    Ok(())
}

async fn send_test_request(connection: &TacacsClient) -> anyhow::Result<()> {
    let accounting_request = AccountingRequest {
        flags: TacacsAccountingFlags::STOP,
        authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNone,
        priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::MIN,
        authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
        authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
        user: "admin".to_string(),
        port: "test".to_string(),
        rem_address: "1.1.1.1".to_string(),
        args: vec!["cmd=test".to_string()],
    };

    connection
        .execute(&AccountingExchange::new(accounting_request)?)
        .await?;
    Ok(())
}
