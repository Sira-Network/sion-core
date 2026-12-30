//! Zero-dependency UTC calendar and date formatting helpers replacing `chrono`.

const MIN_UTC_TS: i64 = -62_135_596_800; // 0001-01-01T00:00:00Z
const MAX_UTC_TS: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Decomposed UTC date/time with Monday-indexed weekday (`0 = Mon .. 6 = Sun`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub weekday_mon0: u8,
}

impl UtcDateTime {
    /// Converts a Unix timestamp in seconds into UTC calendar fields using Howard Hinnant's
    /// proleptic Gregorian algorithm, returning `None` outside `0001-01-01..=9999-12-31`.
    pub fn from_unix_timestamp(ts: i64) -> Option<Self> {
        if !(MIN_UTC_TS..=MAX_UTC_TS).contains(&ts) {
            return None;
        }
        let days = ts.div_euclid(86_400);
        let secs_of_day = ts.rem_euclid(86_400) as u32;
        let hour = (secs_of_day / 3_600) as u8;
        let minute = ((secs_of_day % 3_600) / 60) as u8;
        let second = (secs_of_day % 60) as u8;
        // 1970-01-01 was Thursday (index 3 in Mon=0..Sun=6).
        let weekday_mon0 = (days + 3).rem_euclid(7) as u8;

        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = (z - era * 146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
        let year = (y + i64::from(m <= 2)) as i32;

        Some(Self {
            year,
            month: m,
            day: d,
            hour,
            minute,
            second,
            weekday_mon0,
        })
    }

    pub fn format_ymd_hm_utc(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            self.year, self.month, self.day, self.hour, self.minute
        )
    }

    pub fn format_rfc3339(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }

    pub fn format_rfc2822(self) -> String {
        format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02} +0000",
            DAYS[self.weekday_mon0 as usize],
            self.day,
            MONTHS[(self.month - 1) as usize],
            self.year,
            self.hour,
            self.minute,
            self.second
        )
    }

    pub fn format_http_gmt(self) -> String {
        format!(
            "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
            DAYS[self.weekday_mon0 as usize],
            self.day,
            MONTHS[(self.month - 1) as usize],
            self.year,
            self.hour,
            self.minute,
            self.second
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_epoch_and_modern_timestamps_match_calendar() {
        let epoch = UtcDateTime::from_unix_timestamp(0).expect("epoch");
        assert_eq!(epoch.format_ymd_hm_utc(), "1970-01-01 00:00 UTC");
        assert_eq!(epoch.format_rfc2822(), "Thu, 01 Jan 1970 00:00:00 +0000");
        assert_eq!(epoch.format_rfc3339(), "1970-01-01T00:00:00+00:00");
        assert_eq!(epoch.weekday_mon0, 3);

        // 2026-12-18 09:15:00 UTC -> Friday (4)
        let modern = UtcDateTime::from_unix_timestamp(1_797_585_300).expect("2026-12-18");
        assert_eq!(modern.format_ymd_hm_utc(), "2026-12-18 09:15 UTC");
        assert_eq!(modern.format_http_gmt(), "Fri, 18 Dec 2026 09:15:00 GMT");
        assert_eq!(modern.weekday_mon0, 4);
    }

    #[test]
    fn leap_days_non_leap_and_bounds_behave_safely() {
        let y2k = UtcDateTime::from_unix_timestamp(951_782_400).expect("2000-02-29");
        assert_eq!((y2k.year, y2k.month, y2k.day, y2k.weekday_mon0), (2000, 2, 29, 1));

        let y2024 = UtcDateTime::from_unix_timestamp(1_709_164_800).expect("2024-02-29");
        assert_eq!((y2024.year, y2024.month, y2024.day, y2024.weekday_mon0), (2024, 2, 29, 3));

        // 2100 is not a leap year, so day after 2100-02-28 is 2100-03-01 (Monday = 0).
        let y2100 = UtcDateTime::from_unix_timestamp(4_107_542_400).expect("2100-03-01");
        assert_eq!((y2100.year, y2100.month, y2100.day, y2100.weekday_mon0), (2100, 3, 1, 0));

        let pre_epoch = UtcDateTime::from_unix_timestamp(-1).expect("pre-epoch");
        assert_eq!(
            (
                pre_epoch.year,
                pre_epoch.month,
                pre_epoch.day,
                pre_epoch.hour,
                pre_epoch.minute,
                pre_epoch.second,
                pre_epoch.weekday_mon0
            ),
            (1969, 12, 31, 23, 59, 59, 2)
        );

        assert!(UtcDateTime::from_unix_timestamp(i64::MIN).is_none());
        assert!(UtcDateTime::from_unix_timestamp(i64::MAX).is_none());
    }
}
