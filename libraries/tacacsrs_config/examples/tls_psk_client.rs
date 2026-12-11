//! Shows how to establish a TLS 1.3 PSK connection through the public client API.

use tacacsrs_config::{TacacsPlusServerBuilder, TacacsPlusServerType};
use tacacsrs_logging::{ProcessLogConfig, install_stderr};
use tacacsrs_protocol::exchange::accounting::AccountingExchange;
use tacacsrs_protocol::accounting::request::AccountingRequest;
use tacacsrs_protocol::enumerations::{
    TacacsAccountingFlags, TacacsAuthenticationMethod, TacacsAuthenticationService,
    TacacsAuthenticationType,
};
use tacacsrs_config::prepare::PrepareOptions;
use tacacsrs_networking::{TacacsClient};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_owned());
    let _log_guard = install_stderr(&ProcessLogConfig::new("tls_psk_client", filter)).ok();

    let server = TacacsPlusServerBuilder::new(
        "tacacs-psk-example",
        TacacsPlusServerType::all(),
        "tacacsserver.local",
        449,
    )
    .with_tls13_epsk("tacacs-client-01", b"my-pre-shared-key-material".to_vec())
    .build();

    let connection = TacacsClient::connect_prepared(tacacsrs_config::prepare::prepare_endpoint(
        &server,
        PrepareOptions::default(),
    )?)
    .await?;
    let response = connection
        .execute(&AccountingExchange::new(AccountingRequest {
            flags: TacacsAccountingFlags::STOP,
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNone,
            priv_lvl: tacacsrs_protocol::privilege::PrivilegeLevel::MIN,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
            user: "admin".to_string(),
            port: "test".to_string(),
            rem_address: "1.1.1.1".to_string(),
            args: vec![
                "service=shell".to_string(),
                "task_id=123".to_string(),
                "cmd=test".to_string(),
            ],
        })?)
        .await?;

    println!("Accounting response: {response:#?}");

    Ok(())
}
