use anyhow::{Context, Result, ensure};
use num_enum::TryFromPrimitive;

use crate::body::TacacsBodyTrait;
use crate::constants::TACACS_ACCOUNTING_REQUEST_MIN_LENGTH;
use crate::enumerations::{
    TacacsAccountingFlags, TacacsAuthenticationMethod, TacacsAuthenticationService,
    TacacsAuthenticationType,
};
use crate::packet::{Packet, PacketTrait};
use crate::operations::AuthorizationArg;
use crate::privilege::PrivilegeLevel;
use crate::wire_io::{WireArgIter, WireReader, validate_printable_ascii};

/// Borrowed, validated view over an accounting `REQUEST` body without heap allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountingRequestWire<'a> {
    pub flags: TacacsAccountingFlags,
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

impl<'a> AccountingRequestWire<'a> {
    /// Returns a zero-allocation iterator over the validated printable US-ASCII arguments.
    pub fn args(&self) -> impl ExactSizeIterator<Item = &'a str> {
        WireArgIter::new(self.arg_lengths, self.args_payload)
    }

    pub(crate) fn validate_semantics(&self) -> Result<()> {
        validate_record_flags(self.flags)?;
        for argument in self.args() {
            AuthorizationArg::validate_wire(argument)
                .context("invalid TACACS+ accounting argument")?;
        }
        Ok(())
    }
}

pub(crate) fn validate_record_flags(flags: TacacsAccountingFlags) -> Result<()> {
    ensure!(!flags.is_empty(), "TACACS+ accounting request requires at least one record flag");
    ensure!(
        !(flags.contains(TacacsAccountingFlags::START)
            && flags.contains(TacacsAccountingFlags::STOP)),
        "TACACS+ accounting START and STOP flags are mutually exclusive"
    );
    ensure!(
        !(flags.contains(TacacsAccountingFlags::STOP)
            && flags.contains(TacacsAccountingFlags::WATCHDOG)),
        "TACACS+ accounting STOP and WATCHDOG flags are mutually exclusive"
    );
    Ok(())
}

// 1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8  1 2 3 4 5 6 7 8
// +----------------+----------------+----------------+----------------+
// |      flags     |  authen_method |    priv_lvl    |  authen_type   |
// +----------------+----------------+----------------+----------------+
// | authen_service |    user_len    |    port_len    |  rem_addr_len  |
// +----------------+----------------+----------------+----------------+
// |    arg_cnt     |   arg_1_len    |   arg_2_len    |      ...       |
// +----------------+----------------+----------------+----------------+
// |   arg_N_len    |    user ...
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

#[derive(Debug)]
pub struct AccountingRequest {
    pub flags: TacacsAccountingFlags,
    pub authen_method: TacacsAuthenticationMethod,
    pub priv_lvl: PrivilegeLevel,
    pub authen_type: TacacsAuthenticationType,
    pub authen_service: TacacsAuthenticationService,
    pub user: String,
    pub port: String,
    pub rem_address: String,
    pub args: Vec<String>,
}

impl AccountingRequest {
    /// Validates and borrows a complete accounting `REQUEST` body without heap allocation.
    ///
    /// # Errors
    /// Returns an error if the body length differs from its declared fields or
    /// any field value is invalid.
    pub fn validate_wire(data: &[u8]) -> anyhow::Result<AccountingRequestWire<'_>> {
        if data.len() < TACACS_ACCOUNTING_REQUEST_MIN_LENGTH {
            anyhow::bail!(
                "accounting request body is too short for fixed fields: expected at least {TACACS_ACCOUNTING_REQUEST_MIN_LENGTH}, actual {}",
                data.len()
            );
        }
        let mut reader = WireReader::new(data);
        let flags =
            TacacsAccountingFlags::from_bits(reader.read_u8("failed to read accounting flags")?)
                .context("invalid accounting flags")?;
        let authen_method = TacacsAuthenticationMethod::try_from_primitive(
            reader.read_u8("failed to read authen_method")?,
        )
        .context("invalid authen_method")?;
        let priv_lvl = PrivilegeLevel::try_from(reader.read_u8("failed to read priv_lvl")?)
            .context("invalid accounting privilege level")?;
        let authen_type = TacacsAuthenticationType::try_from_primitive(
            reader.read_u8("failed to read authen_type")?,
        )
        .context("invalid authen_type")?;
        let authen_service = TacacsAuthenticationService::try_from_primitive(
            reader.read_u8("failed to read authen_service")?,
        )
        .context("invalid authen_service")?;
        let user_len = usize::from(reader.read_u8("failed to read user_len")?);
        let port_len = usize::from(reader.read_u8("failed to read port_len")?);
        let rem_addr_len = usize::from(reader.read_u8("failed to read rem_addr_len")?);
        let arg_cnt = usize::from(reader.read_u8("failed to read arg_cnt")?);

        let arg_lengths = reader.read_bytes(
            arg_cnt,
            "accounting request body is too short for argument length fields",
        )?;
        let args_total_len: usize = arg_lengths.iter().map(|&len| usize::from(len)).sum();
        let expected = TACACS_ACCOUNTING_REQUEST_MIN_LENGTH
            + arg_cnt
            + user_len
            + port_len
            + rem_addr_len
            + args_total_len;
        reader.ensure_exact_length(expected, "accounting request")?;

        let user = reader.read_ascii(user_len, "accounting request user")?;
        let port = reader.read_ascii(port_len, "accounting request port")?;
        let rem_address = reader.read_ascii(rem_addr_len, "accounting request rem_address")?;
        let args_payload = reader.read_bytes(args_total_len, "failed to read args")?;
        reader.finish("accounting request")?;

        let mut arg_reader = WireReader::new(args_payload);
        for &arg_len in arg_lengths {
            arg_reader.read_ascii(usize::from(arg_len), "accounting request argument")?;
        }
        arg_reader.finish("accounting arguments")?;

        Ok(AccountingRequestWire {
            flags,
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

    /// Decodes a complete accounting `REQUEST` packet body.
    ///
    /// # Errors
    /// Returns an error if the packet body length differs from its declared
    /// fields or contains invalid values.
    pub fn from_packet(packet: &Packet) -> Result<Self, anyhow::Error> {
        Self::from_bytes(packet.body()).context("invalid TACACS+ accounting request")
    }

    /// Decodes a complete accounting `REQUEST` body.
    ///
    /// # Errors
    /// Returns an error if `data` does not match its declared length or
    /// contains invalid field values.
    pub fn from_bytes(data: &[u8]) -> Result<Self, anyhow::Error> {
        let wire = Self::validate_wire(data)?;
        Ok(Self {
            flags: wire.flags,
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

impl TacacsBodyTrait for AccountingRequest {
    fn to_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let user_len = u8::try_from(self.user.len())
            .context("accounting request user field exceeds 255 bytes")?;
        let port_len = u8::try_from(self.port.len())
            .context("accounting request port field exceeds 255 bytes")?;
        let rem_addr_len = u8::try_from(self.rem_address.len())
            .context("accounting request rem_address field exceeds 255 bytes")?;
        let arg_cnt =
            u8::try_from(self.args.len()).context("accounting request args count exceeds 255")?;
        validate_printable_ascii(self.user.as_bytes(), "accounting request user")?;
        validate_printable_ascii(self.port.as_bytes(), "accounting request port")?;
        validate_printable_ascii(self.rem_address.as_bytes(), "accounting request rem_address")?;

        let total = TACACS_ACCOUNTING_REQUEST_MIN_LENGTH
            + self.args.len()
            + self.user.len()
            + self.port.len()
            + self.rem_address.len()
            + self.args.iter().map(String::len).sum::<usize>();

        let mut data = Vec::with_capacity(total);
        data.push(self.flags.bits());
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
                .context("accounting request arg field exceeds 255 bytes")?;
            validate_printable_ascii(arg.as_bytes(), "accounting request argument")?;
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
    use crate::enumerations::{TacacsFlags, TacacsMajorVersion, TacacsMinorVersion, TacacsType};
    use crate::header::Header;
    use crate::packet::PacketTrait;

    use super::*;

    fn generate_accounting_request_data() -> Vec<u8> {
        vec![
            TacacsAccountingFlags::empty().bits(), // 0: flags
            TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus as u8, // 1: authen_method
            0,                                     // 2: priv_lvl
            TacacsAuthenticationType::TacPlusAuthenTypePap as u8, // 3: authen_type
            TacacsAuthenticationService::TacPlusAuthenSvcNone as u8, // 4: authen_service
            1,                                     // 5: user_len
            1,                                     // 6: port_len
            1,                                     // 7: rem_addr_len
            3,                                     // 8: arg_cnt
            1,                                     // 9+0: arg_1_len
            1,                                     // 9+1: arg_2_len
            1,                                     // 9+2: arg_3_len
            b'A',                                  // 12: user
            b'B',                                  // 13: port
            b'C',                                  // 14: rem_addr
            b'D',                                  // 15: arg_1
            b'E',                                  // 16: arg_2
            b'F',                                  // 17: arg_3
        ]
    }

    #[test]
    fn test_too_short_body_is_rejected() {
        let data: Vec<u8> = vec![0; TACACS_ACCOUNTING_REQUEST_MIN_LENGTH - 1];
        let err = AccountingRequest::from_bytes(&data)
            .expect_err("a short body must cause decoding to fail");
        assert!(err.to_string().contains("body is too short"), "Actual error: {err}");
    }

    #[test]
    fn test_from_bytes_rejects_trailing_bytes() {
        let mut data = generate_accounting_request_data();
        assert!(AccountingRequest::from_bytes(&data).is_ok());
        data.push(0);
        assert!(AccountingRequest::from_bytes(&data).is_err());
    }

    #[test]
    fn accounting_request_preserves_space_only_username() {
        let mut request =
            AccountingRequest::from_bytes(&generate_accounting_request_data()).unwrap();
        request.user = "   ".to_owned();

        let body = request.to_bytes().unwrap();
        assert_eq!(AccountingRequest::from_bytes(&body).unwrap().user, "   ");
    }

    #[test]
    fn test_missing_arg_size_fields_is_rejected() {
        // arg_cnt is 3, but no argument length octets follow.
        let data: Vec<u8> = vec![0, 0, 0, 0, 0, 0, 0, 0, 3];
        let err = AccountingRequest::from_bytes(&data)
            .expect_err("missing argument lengths must cause decoding to fail");
        assert!(err.to_string().contains("body is too short"), "Actual error: {err}");
    }

    #[test]
    fn test_from_packet_short_body_does_not_panic() {
        let header = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 1,
            flags: TacacsFlags::empty(),
            session_id: 1,
            length: 3,
        };
        let packet = Packet::new(header, vec![0x00, 0x00, 0x00]).unwrap();
        let result = AccountingRequest::from_packet(&packet);
        assert!(result.is_err(), "a packet with a short body must fail");
    }

    #[test]
    fn test_from_data() {
        let data = generate_accounting_request_data();
        let accounting_request = AccountingRequest::from_bytes(data.as_slice()).unwrap();

        assert_eq!(accounting_request.flags.bits(), 0);
        assert_eq!(
            accounting_request.authen_method,
            TacacsAuthenticationMethod::TacPlusAuthenMethodTacacsplus
        );
        assert_eq!(accounting_request.priv_lvl, PrivilegeLevel::MIN);
        assert_eq!(accounting_request.authen_type, TacacsAuthenticationType::TacPlusAuthenTypePap);
        assert_eq!(
            accounting_request.authen_service,
            TacacsAuthenticationService::TacPlusAuthenSvcNone
        );
        assert_eq!(accounting_request.user, "A");
        assert_eq!(accounting_request.port, "B");
        assert_eq!(accounting_request.rem_address, "C");
        assert_eq!(accounting_request.args.len(), 3);
        assert_eq!(accounting_request.args[0], "D");
        assert_eq!(accounting_request.args[1], "E");
        assert_eq!(accounting_request.args[2], "F");
    }

    #[test]
    fn test_to_data() {
        let data = generate_accounting_request_data();
        let accounting_request = AccountingRequest::from_bytes(data.as_slice()).unwrap();
        let new_data = accounting_request.to_bytes().unwrap();

        assert_eq!(data, new_data);
    }

    #[test]
    fn test_wire_reader_rejects_short_remaining_buffer() {
        let data = vec![65_u8, 66, 67, 68, 69, 70];
        let mut reader = WireReader::new(data.as_slice());
        let err = reader
            .read_ascii(700, "accounting argument")
            .expect_err("a short remaining buffer must cause string conversion to fail");
        assert!(err.to_string().contains("remaining buffer is too short"), "Actual error: {err}");
    }

    #[test]
    fn test_read_bytes_not_enough_data() {
        let data = vec![65_u8, 66, 67, 68, 69, 70];
        let err = AccountingRequest::from_bytes(data.as_slice())
            .expect_err("short data must cause from_bytes to fail");
        assert!(err.to_string().contains("body is too short"), "Actual error: {err}");
    }

    #[test]
    fn test_read_bytes_incorrect_accounting_flags() {
        let mut data = generate_accounting_request_data();
        data[0] = 0b1111_1111;
        let err = AccountingRequest::from_bytes(data.as_slice())
            .expect_err("invalid flags must cause from_bytes to fail");
        assert!(err.to_string().contains("invalid accounting flags"), "Actual error: {err}");
    }

    #[test]
    fn test_read_bytes_incorrect_authen_method() {
        let mut data = generate_accounting_request_data();
        data[1] = 0b1111_1111;
        let err = AccountingRequest::from_bytes(data.as_slice())
            .expect_err("an invalid authen_method must cause from_bytes to fail");
        assert!(err.to_string().contains("invalid authen_method"), "Actual error: {err}");
    }

    #[test]
    fn test_read_bytes_incorrect_authen_type() {
        let mut data = generate_accounting_request_data();
        data[3] = 0b1111_1111;
        let err = AccountingRequest::from_bytes(data.as_slice())
            .expect_err("an invalid authen_type must cause from_bytes to fail");
        assert!(err.to_string().contains("invalid authen_type"), "Actual error: {err}");
    }

    #[test]
    fn test_read_bytes_incorrect_authen_service() {
        let mut data = generate_accounting_request_data();
        data[4] = 0b1111_1111;
        let err = AccountingRequest::from_bytes(data.as_slice())
            .expect_err("an invalid authen_service must cause from_bytes to fail");
        assert!(err.to_string().contains("invalid authen_service"), "Actual error: {err}");
    }

    #[test]
    fn test_packet_has_nonzero_argcount_but_missing_arg_sizes_data() {
        let mut data = generate_accounting_request_data();
        data.truncate(TACACS_ACCOUNTING_REQUEST_MIN_LENGTH);
        let err = AccountingRequest::from_bytes(data.as_slice())
            .expect_err("a missing arg_size must cause packet parsing to fail");
        assert!(err.to_string().contains("argument length fields"), "Actual error: {err}");
    }

    #[test]
    fn test_from_packet() {
        let data = generate_accounting_request_data();
        #[allow(clippy::cast_possible_truncation)] // test data is small
        let header = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 0,
            flags: TacacsFlags::empty(),
            session_id: 0,
            length: data.len() as u32,
        };

        let packet = Packet::new(header, data).unwrap();

        let accounting_request = AccountingRequest::from_packet(&packet).unwrap();

        assert_eq!(accounting_request.to_bytes().unwrap(), packet.body());
    }

    #[test]
    fn test_correct_packet_size_with_invalid_size_based_on_parameters() {
        let mut data = generate_accounting_request_data();
        data[5] = 255; // Set user_len to 255.

        #[allow(clippy::cast_possible_truncation)] // test data is small
        let header = Header {
            major_version: TacacsMajorVersion::TacacsPlusMajor1,
            minor_version: TacacsMinorVersion::TacacsPlusMinorVerDefault,
            tacacs_type: TacacsType::TacPlusAccounting,
            seq_no: 0,
            flags: TacacsFlags::empty(),
            session_id: 0,
            length: data.len() as u32,
        };

        let packet = Packet::new(header, data).unwrap();

        let err = AccountingRequest::from_packet(&packet)
            .expect_err("an invalid body length must cause packet parsing to fail");
        let message = format!("{err:#}");
        assert!(
            message.contains("invalid accounting request body length"),
            "Actual error: {message}"
        );
    }
}
