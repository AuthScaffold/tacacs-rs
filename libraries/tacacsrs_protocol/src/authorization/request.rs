use anyhow::Context;
use num_enum::TryFromPrimitive;

use crate::body::TacacsBodyTrait;
use crate::enumerations::{
    TacacsAuthenticationMethod, TacacsAuthenticationService, TacacsAuthenticationType,
};
use crate::packet::{Packet, PacketTrait};
use crate::privilege::PrivilegeLevel;
use crate::wire_io::{WireArgIter, WireReader, validate_printable_ascii};

const AUTHORIZATION_REQUEST_MIN_LENGTH: usize = 8;

/// Borrowed, validated view over an authorization `REQUEST` body without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationRequestWire<'a> {
    pub authen_method: TacacsAuthenticationMethod,
    pub priv_lvl: PrivilegeLevel,
    pub authen_type: TacacsAuthenticationType,
    pub authen_service: TacacsAuthenticationService,
    pub user: &'a str,
    pub port: &'a str,
    pub rem_address: &'a str,
    arg_lengths: &'a [u8],
    args_payload: &'a [u8],
}

impl<'a> AuthorizationRequestWire<'a> {
    /// Returns a zero-allocation iterator over the validated printable US-ASCII arguments.
    pub fn args(&self) -> impl ExactSizeIterator<Item = &'a str> {
        WireArgIter::new(self.arg_lengths, self.args_payload)
    }
}

//  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// | authen_method  |    priv_lvl    |  authen_type   | authen_service |
// +----------------+----------------+----------------+----------------+
// |    user_len    |    port_len    |  rem_addr_len  |    arg_cnt     |
// +----------------+----------------+----------------+----------------+
// |   arg_1_len    |   arg_2_len    |      ...       |   arg_N_len    |
// +----------------+----------------+----------------+----------------+
// |   user ...
// +----------------+----------------+----------------+----------------+
// |   port ...
// +----------------+----------------+----------------+----------------+
// |   rem_addr ...
// +----------------+----------------+----------------+----------------+
// |   arg_1 ...
// +----------------+----------------+----------------+----------------+
// |   arg_2 ...
// +----------------+----------------+----------------+----------------+
// |   ...
// +----------------+----------------+----------------+----------------+
// |   arg_N ...
// +----------------+----------------+----------------+----------------+

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    pub authen_method: TacacsAuthenticationMethod,
    pub priv_lvl: PrivilegeLevel,
    pub authen_type: TacacsAuthenticationType,
    pub authen_service: TacacsAuthenticationService,
    pub user: String,
    pub port: String,
    pub rem_address: String,
    pub args: Vec<String>,
}

impl AuthorizationRequest {
    /// Validates and borrows a complete authorization `REQUEST` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(data: &[u8]) -> anyhow::Result<AuthorizationRequestWire<'_>> {
        if data.len() < AUTHORIZATION_REQUEST_MIN_LENGTH {
            anyhow::bail!(
                "authorization request body is too short for fixed fields: expected at least {AUTHORIZATION_REQUEST_MIN_LENGTH}, actual {}",
                data.len()
            );
        }
        let mut reader = WireReader::new(data);
        let authen_method = TacacsAuthenticationMethod::try_from_primitive(
            reader.read_u8("failed to read authen_method")?,
        )
        .context("invalid authorization authen_method")?;
        let priv_lvl = PrivilegeLevel::try_from(reader.read_u8("failed to read priv_lvl")?)
            .context("invalid authorization privilege level")?;
        let authen_type = TacacsAuthenticationType::try_from_primitive(
            reader.read_u8("failed to read authen_type")?,
        )
        .context("invalid authorization authen_type")?;
        let authen_service = TacacsAuthenticationService::try_from_primitive(
            reader.read_u8("failed to read authen_service")?,
        )
        .context("invalid authorization authen_service")?;
        let user_len = usize::from(reader.read_u8("failed to read user_len")?);
        let port_len = usize::from(reader.read_u8("failed to read port_len")?);
        let rem_addr_len = usize::from(reader.read_u8("failed to read rem_addr_len")?);
        let arg_cnt = usize::from(reader.read_u8("failed to read arg_cnt")?);

        let arg_lengths = reader.read_bytes(
            arg_cnt,
            "authorization request body is too short for argument length fields",
        )?;
        let args_total_len: usize = arg_lengths.iter().map(|&len| usize::from(len)).sum();
        let expected = AUTHORIZATION_REQUEST_MIN_LENGTH
            + arg_cnt
            + user_len
            + port_len
            + rem_addr_len
            + args_total_len;
        reader.ensure_exact_length(expected, "authorization request")?;

        let user = reader.read_ascii(user_len, "authorization request user")?;
        let port = reader.read_ascii(port_len, "authorization request port")?;
        let rem_address = reader.read_ascii(rem_addr_len, "authorization request rem_address")?;
        let args_payload = reader.read_bytes(args_total_len, "failed to read args")?;
        reader.finish("authorization request")?;

        let mut arg_reader = WireReader::new(args_payload);
        for &arg_len in arg_lengths {
            arg_reader.read_ascii(usize::from(arg_len), "authorization request argument")?;
        }
        arg_reader.finish("authorization arguments")?;

        Ok(AuthorizationRequestWire {
            authen_method,
            priv_lvl,
            authen_type,
            authen_service,
            user,
            port,
            rem_address,
            arg_lengths,
            args_payload,
        })
    }

    /// Decodes a complete authorization `REQUEST` packet body.
    ///
    /// # Errors
    /// Returns an error if the packet body length differs from its declared
    /// fields or contains invalid values.
    pub fn from_packet(packet: &Packet) -> anyhow::Result<Self> {
        Self::from_bytes(packet.body()).context("invalid TACACS+ authorization request")
    }

    /// Decodes a complete authorization `REQUEST` body.
    ///
    /// # Errors
    /// Returns an error if `data` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let wire = Self::validate_wire(data)?;
        Ok(Self {
            authen_method: wire.authen_method,
            priv_lvl: wire.priv_lvl,
            authen_type: wire.authen_type,
            authen_service: wire.authen_service,
            user: wire.user.to_owned(),
            port: wire.port.to_owned(),
            rem_address: wire.rem_address.to_owned(),
            args: wire.args().map(str::to_owned).collect(),
        })
    }
}

impl TacacsBodyTrait for AuthorizationRequest {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let user_len = u8::try_from(self.user.len())
            .context("authorization request user field exceeds 255 bytes")?;
        let port_len = u8::try_from(self.port.len())
            .context("authorization request port field exceeds 255 bytes")?;
        let rem_addr_len = u8::try_from(self.rem_address.len())
            .context("authorization request rem_address field exceeds 255 bytes")?;
        let arg_cnt = u8::try_from(self.args.len())
            .context("authorization request args count exceeds 255")?;
        validate_printable_ascii(self.user.as_bytes(), "authorization request user")?;
        validate_printable_ascii(self.port.as_bytes(), "authorization request port")?;
        validate_printable_ascii(self.rem_address.as_bytes(), "authorization request rem_address")?;

        let total = AUTHORIZATION_REQUEST_MIN_LENGTH
            + self.args.len()
            + self.user.len()
            + self.port.len()
            + self.rem_address.len()
            + self.args.iter().map(String::len).sum::<usize>();

        let mut data = Vec::with_capacity(total);
        data.push(self.authen_method as u8);
        data.push(self.priv_lvl.get());
        data.push(self.authen_type as u8);
        data.push(self.authen_service as u8);
        data.push(user_len);
        data.push(port_len);
        data.push(rem_addr_len);
        data.push(arg_cnt);

        for arg in &self.args {
            let arg_len = u8::try_from(arg.len())
                .context("authorization request arg field exceeds 255 bytes")?;
            validate_printable_ascii(arg.as_bytes(), "authorization request argument")?;
            data.push(arg_len);
        }

        data.extend(self.user.as_bytes());
        data.extend(self.port.as_bytes());
        data.extend(self.rem_address.as_bytes());
        for arg in &self.args {
            data.extend(arg.as_bytes());
        }

        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_request_round_trips() {
        let request = AuthorizationRequest {
            authen_method: TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus,
            priv_lvl: PrivilegeLevel::MAX,
            authen_type: TacacsAuthenticationType::TacPlusAuthenTypeAscii,
            authen_service: TacacsAuthenticationService::TacPlusAuthenSvcLogin,
            user: "  Alice  Smith ".to_owned(),
            port: "pts/0".to_owned(),
            rem_address: "192.0.2.10".to_owned(),
            args: vec!["service=shell".to_owned(), "cmd=show".to_owned()],
        };

        let decoded = AuthorizationRequest::from_bytes(&request.to_bytes().unwrap()).unwrap();

        assert_eq!(decoded, request);
        let mut trailing = request.to_bytes().unwrap();
        trailing.push(0);
        assert!(AuthorizationRequest::from_bytes(&trailing).is_err());
    }
}
