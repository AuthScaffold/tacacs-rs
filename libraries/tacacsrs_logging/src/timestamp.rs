//! Pure-integer UTC RFC 3339 millisecond timestamp formatting.
//!
//! Uses 64-bit Unix epoch arithmetic so 32-bit targets remain immune to year
//! 2038 signed `time_t` limits.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Fixed byte length of `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub const RFC3339_MILLIS_LEN: usize = 24;

/// Formats `time` as an UTC RFC 3339 timestamp with millisecond precision.
///
/// Times prior to `UNIX_EPOCH` clamp to `1970-01-01T00:00:00.000Z`.
#[must_use]
pub fn format_rfc3339_millis(time: SystemTime) -> [u8; RFC3339_MILLIS_LEN] {
    let elapsed = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    format_epoch_duration(elapsed)
}

#[must_use]
fn format_epoch_duration(elapsed: Duration) -> [u8; RFC3339_MILLIS_LEN] {
    let total_secs = elapsed.as_secs();
    let millis = elapsed.subsec_millis();

    let days = total_secs / 86_400;
    let secs_of_day = total_secs % 86_400;
    let hour = (secs_of_day / 3_600) as u32;
    let minute = ((secs_of_day % 3_600) / 60) as u32;
    let second = (secs_of_day % 60) as u32;

    let (year, month, day) = civil_from_days(days);
    let clamped_year = year.min(9999);

    let mut out = *b"1970-01-01T00:00:00.000Z";
    write_4(&mut out[0..4], clamped_year);
    write_2(&mut out[5..7], month);
    write_2(&mut out[8..10], day);
    write_2(&mut out[11..13], hour);
    write_2(&mut out[14..16], minute);
    write_2(&mut out[17..19], second);
    write_3(&mut out[20..23], millis);
    out
}

/// Converts days since `1970-01-01` to proleptic Gregorian `(year, month, day)`.
///
/// Adapted from Howard Hinnant's civil-from-days algorithm over unsigned 64-bit days.
const fn civil_from_days(days_since_epoch: u64) -> (u32, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 {
        mp + 3
    } else {
        mp - 9
    };
    let year = if m <= 2 {
        y + 1
    } else {
        y
    };
    #[allow(clippy::cast_possible_truncation)]
    (year as u32, m as u32, d as u32)
}

const fn write_2(buf: &mut [u8], value: u32) {
    buf[0] = b'0' + ((value / 10) % 10) as u8;
    buf[1] = b'0' + (value % 10) as u8;
}

const fn write_3(buf: &mut [u8], value: u32) {
    buf[0] = b'0' + ((value / 100) % 10) as u8;
    buf[1] = b'0' + ((value / 10) % 10) as u8;
    buf[2] = b'0' + (value % 10) as u8;
}

const fn write_4(buf: &mut [u8], value: u32) {
    buf[0] = b'0' + ((value / 1_000) % 10) as u8;
    buf[1] = b'0' + ((value / 100) % 10) as u8;
    buf[2] = b'0' + ((value / 10) % 10) as u8;
    buf[3] = b'0' + (value % 10) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_utc_timestamps_accurately() {
        assert_eq!(
            std::str::from_utf8(&format_rfc3339_millis(UNIX_EPOCH)).unwrap(),
            "1970-01-01T00:00:00.000Z"
        );
        // 2026-12-10T12:38:49.012Z = 1796906329s + 12ms
        let sample = UNIX_EPOCH + Duration::from_millis(1_796_906_329_012);
        assert_eq!(
            std::str::from_utf8(&format_rfc3339_millis(sample)).unwrap(),
            "2026-12-10T12:38:49.012Z"
        );
        // Leap day: 2024-02-29T23:59:59.999Z = 1709251199s + 999ms
        let leap = UNIX_EPOCH + Duration::from_millis(1_709_251_199_999);
        assert_eq!(
            std::str::from_utf8(&format_rfc3339_millis(leap)).unwrap(),
            "2024-02-29T23:59:59.999Z"
        );
        // Post-2038 32-bit signed boundary: 2040-01-01T00:00:00.000Z = 2208988800s
        let post_2038 = UNIX_EPOCH + Duration::from_secs(2_208_988_800);
        assert_eq!(
            std::str::from_utf8(&format_rfc3339_millis(post_2038)).unwrap(),
            "2040-01-01T00:00:00.000Z"
        );
    }
}
