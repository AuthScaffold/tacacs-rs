use anyhow::Context;
use num_enum::TryFromPrimitive;
use zeroize::Zeroize;

use crate::body::TacacsBodyTrait;
use crate::enumerations::{
    TacacsAuthenticationAction, TacacsAuthenticationService, TacacsAuthenticationType,
};
use crate::packet::{Packet, PacketTrait};
use crate::privilege::PrivilegeLevel;
use crate::wire_io::{WireReader, validate_printable_ascii};

const AUTHENTICATION_START_MIN_LENGTH: usize = 8;

fn validate_start_data(authen_type: TacacsAuthenticationType, data: &[u8]) -> anyhow::Result<()> {
    if authen_type == TacacsAuthenticationType::TacPlusAuthenTypePap {
        validate_printable_ascii(data, "PAP password")?;
    }
    Ok(())
}

/// Borrowed, validated view over an authentication `START` body without heap allocation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationStartWire<'a> {
    pub action: TacacsAuthenticationAction,
    pub priv_lvl: PrivilegeLevel,
    pub authen_type: TacacsAuthenticationType,
    pub authen_service: TacacsAuthenticationService,
    pub user: &'a str,
    pub port: &'a str,
    pub rem_address: &'a str,
    pub data: &'a [u8],
}

//  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// |    action      |    priv_lvl    |  authen_type   | authen_service |
// +----------------+----------------+----------------+----------------+
// |    user_len    |    port_len    |  rem_addr_len  |    data_len    |
// +----------------+----------------+----------------+----------------+
// |    user ...
// +----------------+----------------+----------------+----------------+
// |    port ...
// +----------------+----------------+----------------+----------------+
// |    rem_addr ...
// +----------------+----------------+----------------+----------------+
// |    data...
// +----------------+----------------+----------------+----------------+

#[derive(Clone, PartialEq, Eq)]
pub struct AuthenticationStart {
    pub action: TacacsAuthenticationAction,
    pub priv_lvl: PrivilegeLevel,
    pub authen_type: TacacsAuthenticationType,
    pub authen_service: TacacsAuthenticationService,
    pub user: String,
    pub port: String,
    pub rem_address: String,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for AuthenticationStart {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticationStart")
            .field("action", &self.action)
            .field("priv_lvl", &self.priv_lvl)
            .field("authen_type", &self.authen_type)
            .field("authen_service", &self.authen_service)
            .field("user", &self.user)
            .field("port", &self.port)
            .field("rem_address", &self.rem_address)
            .field("data_length", &self.data.len())
            .field("data", &"<redacted>")
            .finish()
    }
}

impl Drop for AuthenticationStart {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl AuthenticationStart {
    /// Validates and borrows a complete authentication `START` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(data: &[u8]) -> anyhow::Result<AuthenticationStartWire<'_>> {
        if data.len() < AUTHENTICATION_START_MIN_LENGTH {
            anyhow::bail!(
                "invalid authentication start body length: expected at least {AUTHENTICATION_START_MIN_LENGTH}, actual {}",
                data.len()
            );
        }
        let mut reader = WireReader::new(data);
        let action = TacacsAuthenticationAction::try_from_primitive(
            reader.read_u8("failed to read action")?,
        )
        .context("invalid authentication action")?;
        let priv_lvl = PrivilegeLevel::try_from(reader.read_u8("failed to read priv_lvl")?)
            .context("invalid authentication privilege level")?;
        let authen_type = TacacsAuthenticationType::try_from_primitive(
            reader.read_u8("failed to read authen_type")?,
        )
        .context("invalid authentication authen_type")?;
        let authen_service = TacacsAuthenticationService::try_from_primitive(
            reader.read_u8("failed to read authen_service")?,
        )
        .context("invalid authentication authen_service")?;
        let user_len = usize::from(reader.read_u8("failed to read user_len")?);
        let port_len = usize::from(reader.read_u8("failed to read port_len")?);
        let rem_addr_len = usize::from(reader.read_u8("failed to read rem_addr_len")?);
        let data_len = usize::from(reader.read_u8("failed to read data_len")?);

        let expected =
            AUTHENTICATION_START_MIN_LENGTH + user_len + port_len + rem_addr_len + data_len;
        reader.ensure_exact_length(expected, "authentication start")?;

        let user = reader.read_ascii(user_len, "authentication start user")?;
        let port = reader.read_ascii(port_len, "authentication start port")?;
        let rem_address = reader.read_ascii(rem_addr_len, "authentication start rem_address")?;
        let payload = reader.read_bytes(data_len, "failed to read data")?;
        validate_start_data(authen_type, payload)?;
        reader.finish("authentication start")?;

        Ok(AuthenticationStartWire {
            action,
            priv_lvl,
            authen_type,
            authen_service,
            user,
            port,
            rem_address,
            data: payload,
        })
    }

    /// Decodes a complete authentication `START` packet body.
    ///
    /// # Errors
    /// Returns an error if the packet body length differs from its declared
    /// fields or contains invalid values.
    pub fn from_packet(packet: &Packet) -> anyhow::Result<Self> {
        Self::from_bytes(packet.body()).context("invalid TACACS+ authentication start")
    }

    /// Decodes a complete authentication `START` body.
    ///
    /// # Errors
    /// Returns an error if `data` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let wire = Self::validate_wire(data)?;
        Ok(Self {
            action: wire.action,
            priv_lvl: wire.priv_lvl,
            authen_type: wire.authen_type,
            authen_service: wire.authen_service,
            user: wire.user.to_owned(),
            port: wire.port.to_owned(),
            rem_address: wire.rem_address.to_owned(),
            data: wire.data.to_vec(),
        })
    }
}

impl TacacsBodyTrait for AuthenticationStart {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let user_len = u8::try_from(self.user.len())
            .context("authentication start user field exceeds 255 bytes")?;
        let port_len = u8::try_from(self.port.len())
            .context("authentication start port field exceeds 255 bytes")?;
        let rem_addr_len = u8::try_from(self.rem_address.len())
            .context("authentication start rem_address field exceeds 255 bytes")?;
        let data_len = u8::try_from(self.data.len())
            .context("authentication start data field exceeds 255 bytes")?;
        validate_printable_ascii(self.user.as_bytes(), "authentication start user")?;
        validate_printable_ascii(self.port.as_bytes(), "authentication start port")?;
        validate_printable_ascii(self.rem_address.as_bytes(), "authentication start rem_address")?;
        validate_start_data(self.authen_type, &self.data)?;

        let total = AUTHENTICATION_START_MIN_LENGTH
            + self.user.len()
            + self.port.len()
            + self.rem_address.len()
            + self.data.len();

        let mut bytes = Vec::with_capacity(total);
        bytes.push(self.action as u8);
        bytes.push(self.priv_lvl.get());
        bytes.push(self.authen_type as u8);
        bytes.push(self.authen_service as u8);
        bytes.push(user_len);
        bytes.push(port_len);
        bytes.push(rem_addr_len);
        bytes.push(data_len);
        bytes.extend(self.user.as_bytes());
        bytes.extend(self.port.as_bytes());
        bytes.extend(self.rem_address.as_bytes());
        bytes.extend(&self.data);

        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};
    use crate::header::Header;

    #[test]
    fn authentication_start_round_trips() {
        let start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::MAX,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "  Alice  Smith ".to_owned(),
            port: "tty1".to_owned(),
            rem_address: "192.0.2.10".to_owned(),
            data: b"password".to_vec(),
        };

        let decoded = AuthenticationStart::from_bytes(&start.to_bytes().unwrap()).unwrap();

        assert_eq!(decoded, start);
        let mut trailing = start.to_bytes().unwrap();
        trailing.push(0);
        assert!(AuthenticationStart::from_bytes(&trailing).is_err());
    }

    #[test]
    fn authentication_start_validates_pap_password_but_preserves_chap_bytes() {
        let mut start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::MAX,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeChap,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "admin".to_owned(),
            port: String::new(),
            rem_address: String::new(),
            data: vec![0xff; 18],
        };
        let mut body = start.to_bytes().unwrap();
        assert_eq!(AuthenticationStart::from_bytes(&body).unwrap(), start);

        start.authen_type = TacacsAuthenticationType::TacPlusAuthenTypePap;
        body[2] = start.authen_type as u8;
        for error in [
            start.to_bytes().unwrap_err(),
            AuthenticationStart::from_bytes(&body).unwrap_err(),
        ] {
            assert_eq!(error.to_string(), "PAP password must contain only printable US-ASCII");
        }
    }

    #[test]
    fn authentication_start_rejects_non_printable_ascii_username() {
        let mut start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::MAX,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "ab".to_owned(),
            port: String::new(),
            rem_address: String::new(),
            data: Vec::new(),
        };
        let mut body = start.to_bytes().unwrap();
        for invalid in ["a\t", "\u{e9}"] {
            body[8..10].copy_from_slice(invalid.as_bytes());
            start.user = invalid.to_owned();
            for error in [
                start.to_bytes().unwrap_err(),
                AuthenticationStart::from_bytes(&body).unwrap_err(),
            ] {
                assert_eq!(
                    error.to_string(),
                    "authentication start user must contain only printable US-ASCII"
                );
            }
        }
    }

    #[test]
    fn authentication_start_debug_redacts_data() {
        let start = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::MAX,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypePap,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "admin".to_owned(),
            port: "tty1".to_owned(),
            rem_address: "192.0.2.10".to_owned(),
            data: b"not-in-debug-output".to_vec(),
        };

        let debug = format!("{start:?}");
        assert!(!debug.contains("not-in-debug-output"));
        assert!(debug.contains("<redacted>"));
        assert!(debug.contains("data_length: 19"));
    }

    #[test]
    fn authentication_start_accepts_standard_sendauth_action() {
        let body = vec![
            0x04,
            15,
            TacacsAuthenticationType::TacPlusAuthenTypeAscii as u8,
            TacacsAuthenticationService::TacPlusAuthenSvcLogin as u8,
            0,
            0,
            0,
            0,
        ];

        let decoded = AuthenticationStart::from_bytes(&body).unwrap();

        assert_eq!(decoded.action, TacacsAuthenticationAction::TacPlusAuthenSendauth);
    }

    #[test]
    fn authentication_start_from_packet_validates_length() {
        let body = vec![
            TacacsAuthenticationAction::TacPlusAuthenLogin as u8,
            15,
            TacacsAuthenticationType::TacPlusAuthenTypeAscii as u8,
            TacacsAuthenticationService::TacPlusAuthenSvcLogin as u8,
            5,
            0,
            0,
            0,
            b'a',
        ];
        let packet = Packet::new(
            Header {
                major_version: TacacsMajorVersion::TacacsPlusMajor1,
                minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
                tacacs_type: TacacsType::TacPlusAuthentication,
                seq_no: 1,
                flags: TacacsFlags::TAC_PLUS_UNENCRYPTED_FLAG,
                session_id: 1,
                length: u32::try_from(body.len()).unwrap(),
            },
            body,
        )
        .unwrap();

        let err = AuthenticationStart::from_packet(&packet).unwrap_err();
        let message = format!("{err:#}");

        assert!(
            message.contains("invalid authentication start body length"),
            "Actual error: {message}"
        );
    }

    #[test]
    fn authentication_start_rejects_invalid_action() {
        let mut body = AuthenticationStart {
            action: TacacsAuthenticationAction::TacPlusAuthenLogin,
            priv_lvl: PrivilegeLevel::MAX,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: String::new(),
            port: String::new(),
            rem_address: String::new(),
            data: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        body[0] = 0xff;

        let err = AuthenticationStart::from_bytes(&body).unwrap_err();

        assert!(err.to_string().contains("invalid authentication action"), "Actual error: {err}");
    }
}
