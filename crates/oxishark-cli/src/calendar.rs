// Gregorian calendar with March as month zero. The epoch is 719468 days
// after March 1 of year zero. Leap days fall at the end of each year.
pub(crate) fn parts(seconds: u64, offset: i32) -> (i128, i128, i128, i128) {
    // Widen before shifting. Just west of UTC the first day may be 1969-12-31.
    let local = i128::from(seconds) + i128::from(offset);
    let days = local.div_euclid(86_400) + 719_468;
    let cycle = days / 146_097;
    let day = days % 146_097;
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let ordinal = day - (365 * year + year / 4 - year / 100);
    let month = (5 * ordinal + 2) / 153;
    let d = ordinal - (153 * month + 2) / 5 + 1;
    let y = 400 * cycle + year + i128::from(month >= 10);
    let m = (month + 2) % 12 + 1;
    (y, m, d, ordinal)
}

pub(crate) fn date(seconds: u64, offset: i32, day_of_year: bool) -> String {
    let (y, m, d, ordinal) = parts(seconds, offset);
    if day_of_year {
        // Shift the March-based ordinal to January, accounting for leap day.
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let n = if m <= 2 {
            ordinal - 305
        } else {
            ordinal + 60 + i128::from(leap)
        };
        format!("{y:04}/{n:03}")
    } else {
        format!("{y:04}-{m:02}-{d:02}")
    }
}

#[test]
fn ordinal_dates() {
    assert_eq!(date(0, 0, true), "1970/001");
    assert_eq!(date(0, -1, true), "1969/365");
    assert_eq!(date(951_782_400, 0, true), "2000/060");
    assert_eq!(date(951_868_800, 0, true), "2000/061");
    assert_eq!(date(4_107_542_400, 0, true), "2100/060");
}
