//! Fixed accounting exchanges.

use crate::accounting::{reply::AccountingReply, request::AccountingRequest};
use crate::enumerations::{TacacsMinorVersion, TacacsType};
#[cfg(test)]
use crate::body::TacacsBodyTrait;
use crate::exchange::{FixedExchange, PreparedBody};

/// One TACACS+ accounting request followed by one accounting reply.
#[derive(Debug)]
pub struct AccountingExchange {
    body: PreparedBody,
}

impl AccountingExchange {
    /// Creates an accounting exchange from its protocol request body.
    ///
    /// # Errors
    /// Returns an error for invalid record flags, argument syntax, or fields that exceed codec limits.
    pub fn new(request: AccountingRequest) -> anyhow::Result<Self> {
        let body = PreparedBody::encode(&request)?;
        AccountingRequest::validate_wire(body.as_bytes())?.validate_semantics()?;
        Ok(Self { body })
    }
}


impl FixedExchange for AccountingExchange {
    type Reply = AccountingReply;

    fn packet_type(&self) -> TacacsType {
        TacacsType::TacPlusAccounting
    }

    fn minor_version(&self) -> TacacsMinorVersion {
        TacacsMinorVersion::TacacsPlusMinorVerDefault
    }

    fn request_body(&self) -> &PreparedBody {
        &self.body
    }

    fn decode_reply(&self, body: &[u8]) -> anyhow::Result<Self::Reply> {
        AccountingReply::from_bytes(body)
    }
}

#[cfg(test)]
mod tests {
    use crate::enumerations::{
        TacacsAccountingFlags, TacacsAccountingStatus, TacacsAuthenticationMethod,
        TacacsAuthenticationService, TacacsAuthenticationType,
    };

    use super::*;

    fn request(flags: TacacsAccountingFlags, args: &[&str]) -> AccountingRequest {
        AccountingRequest {
            flags,
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNone,
            priv_lvl: crate::privilege::PrivilegeLevel::MIN,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
            user: "admin".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        }
    }

    #[test]
    fn exchange_rejects_invalid_record_flags_and_arguments() {
        for flags in [
            TacacsAccountingFlags::empty(),
            TacacsAccountingFlags::START | TacacsAccountingFlags::STOP,
            TacacsAccountingFlags::STOP | TacacsAccountingFlags::WATCHDOG,
            TacacsAccountingFlags::all(),
        ] {
            assert!(AccountingExchange::new(request(flags, &["service=shell"])).is_err());
        }
        for argument in ["missing-separator", "=empty-name", "*empty-name", ""] {
            assert!(AccountingExchange::new(request(TacacsAccountingFlags::START, &[argument],))
                .is_err());
        }
    }

    #[test]
    fn exchange_preserves_supported_record_flags_and_argument_order() {
        for flags in [
            TacacsAccountingFlags::START,
            TacacsAccountingFlags::STOP,
            TacacsAccountingFlags::WATCHDOG,
            TacacsAccountingFlags::START | TacacsAccountingFlags::WATCHDOG,
        ] {
            let args = ["service=shell", "cmd=", "cmd-arg*first", "cmd-arg=second"];
            let exchange = AccountingExchange::new(request(flags, &args)).unwrap();
            let decoded =
                AccountingRequest::from_bytes(exchange.request_body().as_bytes()).unwrap();
            assert_eq!(decoded.flags, flags);
            assert_eq!(decoded.args, args);
            assert!(AccountingExchange::new(request(flags, &[])).is_ok());
        }
    }

    #[test]
    fn exchange_encodes_request_and_decodes_reply() -> anyhow::Result<()> {
        let exchange = AccountingExchange::new(AccountingRequest {
            flags: TacacsAccountingFlags::START,
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodNone,
            priv_lvl: crate::privilege::PrivilegeLevel::MIN,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeNotSet,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcNone,
            user: "admin".to_owned(),
            port: "tty0".to_owned(),
            rem_address: "192.0.2.1".to_owned(),
            args: vec!["service=shell".to_owned(), "cmd=show".to_owned()],
        })?;
        let request = AccountingRequest::from_bytes(exchange.request_body().as_bytes())?;
        assert_eq!(request.user, "admin");

        let body = AccountingReply {
            status: TacacsAccountingStatus::TacPlusAcctStatusSuccess,
            server_msg: "accepted".to_owned(),
            data: String::new(),
        }
        .to_bytes()?;
        let reply = exchange.decode_reply(&body)?;
        assert_eq!(reply.status, TacacsAccountingStatus::TacPlusAcctStatusSuccess);
        Ok(())
    }
}
