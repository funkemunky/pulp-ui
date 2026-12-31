//! Minimal, dependency-free 5-field cron parser used for scheduled repository syncs.
//!
//! Supports the standard `minute hour day-of-month month day-of-week` syntax with `*`,
//! lists (`1,15`), ranges (`1-5`), steps (`*/6`, `0-30/10`), month/day names (`jan`, `mon`)
//! and the `@hourly` / `@daily` / `@midnight` / `@weekly` / `@monthly` / `@yearly` macros.
//! All times are UTC. Day-of-month and day-of-week follow Vixie cron semantics: when both
//! are restricted, a day matches if either one matches.

use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc};

/// Minimum time allowed between two scheduled runs, so a typo like `* * * * *`
/// cannot flood Pulp with sync tasks.
pub const MIN_SCHEDULE_INTERVAL_MINUTES: i64 = 15;

/// A built-in schedule template offered on the repository Sync tab.
#[derive(Clone, Debug)]
pub struct CronTemplate {
    pub key: &'static str,
    pub label: &'static str,
    pub expr: &'static str,
}

pub const CRON_TEMPLATES: &[CronTemplate] = &[
    CronTemplate { key: "hourly", label: "Every hour", expr: "0 * * * *" },
    CronTemplate { key: "every-6-hours", label: "Every 6 hours", expr: "0 */6 * * *" },
    CronTemplate { key: "every-12-hours", label: "Every 12 hours", expr: "0 */12 * * *" },
    CronTemplate { key: "nightly", label: "Every night at 02:00 UTC", expr: "0 2 * * *" },
    CronTemplate { key: "weekdays", label: "Weekdays at 01:00 UTC", expr: "0 1 * * 1-5" },
    CronTemplate { key: "weekly", label: "Every Sunday at 03:00 UTC", expr: "0 3 * * 0" },
    CronTemplate { key: "monthly", label: "First day of each month at 04:00 UTC", expr: "0 4 1 * *" },
];

pub fn cron_templates() -> Vec<CronTemplate> {
    CRON_TEMPLATES.to_vec()
}

pub fn find_cron_template(key: &str) -> Option<&'static CronTemplate> {
    CRON_TEMPLATES.iter().find(|t| t.key == key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CronSchedule {
    minutes: u64,
    hours: u64,
    days_of_month: u64,
    months: u64,
    days_of_week: u64,
    dom_restricted: bool,
    dow_restricted: bool,
    normalized: String,
}

const MONTH_NAMES: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DAY_NAMES: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const DAY_LABELS: &[&str] = &[
    "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday",
];

impl CronSchedule {
    pub fn parse(expr: &str) -> Result<Self, String> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err("Enter a cron expression.".into());
        }
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *".to_string(),
            "@daily" | "@midnight" => "0 0 * * *".to_string(),
            "@weekly" => "0 0 * * 0".to_string(),
            "@monthly" => "0 0 1 * *".to_string(),
            "@yearly" | "@annually" => "0 0 1 1 *".to_string(),
            s if s.starts_with('@') => return Err(format!("Unknown cron shortcut '{trimmed}'.")),
            _ => trimmed.to_string(),
        };
        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "A cron expression has 5 fields (minute hour day month weekday); got {}.",
                fields.len()
            ));
        }
        let minutes = parse_field(fields[0], 0, 59, None, "minute")?;
        let hours = parse_field(fields[1], 0, 23, None, "hour")?;
        let days_of_month = parse_field(fields[2], 1, 31, None, "day of month")?;
        let months = parse_field(fields[3], 1, 12, Some((MONTH_NAMES, 1)), "month")?;
        let mut days_of_week = parse_field(fields[4], 0, 7, Some((DAY_NAMES, 0)), "day of week")?;
        if days_of_week & (1 << 7) != 0 {
            days_of_week = (days_of_week & !(1 << 7)) | 1;
        }
        let schedule = Self {
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            dom_restricted: !fields[2].starts_with('*'),
            dow_restricted: !fields[4].starts_with('*'),
            normalized: fields.join(" "),
        };
        if schedule.next_after(Utc::now()).is_none() {
            return Err("This schedule never runs (check the day and month).".into());
        }
        Ok(schedule)
    }

    /// Parse and additionally enforce [`MIN_SCHEDULE_INTERVAL_MINUTES`] between runs.
    pub fn parse_for_sync(expr: &str) -> Result<Self, String> {
        let schedule = Self::parse(expr)?;
        if let Some(gap) = schedule.min_gap_minutes(Utc::now(), 200) {
            if gap < MIN_SCHEDULE_INTERVAL_MINUTES {
                return Err(format!(
                    "Runs would be {gap} minute{} apart. Scheduled syncs need at least {MIN_SCHEDULE_INTERVAL_MINUTES} minutes between runs.",
                    if gap == 1 { "" } else { "s" }
                ));
            }
        }
        Ok(schedule)
    }

    pub fn expression(&self) -> &str {
        &self.normalized
    }

    fn day_matches(&self, dt: &DateTime<Utc>) -> bool {
        let dom = bit(self.days_of_month, dt.day());
        let dow = bit(self.days_of_week, dt.weekday().num_days_from_sunday());
        if self.dom_restricted && self.dow_restricted {
            dom || dow
        } else {
            dom && dow
        }
    }

    /// The first matching minute strictly after `after`.
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let start = after.with_second(0)?.with_nanosecond(0)? + Duration::minutes(1);
        let limit = start + Duration::days(366 * 5);
        let mut t = start;
        let mut guard = 0u32;
        while t < limit {
            guard += 1;
            if guard > 200_000 {
                return None;
            }
            if !bit(self.months, t.month()) {
                let (y, m) = if t.month() == 12 { (t.year() + 1, 1) } else { (t.year(), t.month() + 1) };
                t = Utc.with_ymd_and_hms(y, m, 1, 0, 0, 0).single()?;
                continue;
            }
            if !self.day_matches(&t) {
                t = Utc
                    .with_ymd_and_hms(t.year(), t.month(), t.day(), 0, 0, 0)
                    .single()?
                    + Duration::days(1);
                continue;
            }
            if !bit(self.hours, t.hour()) {
                t = t.with_minute(0)? + Duration::hours(1);
                continue;
            }
            if !bit(self.minutes, t.minute()) {
                t += Duration::minutes(1);
                continue;
            }
            return Some(t);
        }
        None
    }

    /// Smallest gap (in minutes) between the next `samples` consecutive runs.
    pub fn min_gap_minutes(&self, from: DateTime<Utc>, samples: usize) -> Option<i64> {
        let mut prev = self.next_after(from)?;
        let mut min_gap: Option<i64> = None;
        for _ in 0..samples {
            let next = match self.next_after(prev) {
                Some(n) => n,
                None => break,
            };
            let gap = (next - prev).num_minutes();
            min_gap = Some(min_gap.map_or(gap, |g| g.min(gap)));
            prev = next;
        }
        min_gap
    }

    /// Plain-language description of the schedule.
    pub fn describe(&self) -> String {
        if let Some(t) = CRON_TEMPLATES.iter().find(|t| t.expr == self.normalized) {
            return t.label.to_string();
        }
        let f: Vec<&str> = self.normalized.split(' ').collect();
        let (min, hour, dom, month, dow) = (f[0], f[1], f[2], f[3], f[4]);
        let num = |s: &str| s.parse::<u32>().ok();
        let step = |s: &str| s.strip_prefix("*/").and_then(|n| n.parse::<u32>().ok());
        let all = |s: &str| s == "*";

        if all(dom) && all(month) && all(dow) {
            if let Some(n) = step(min) {
                if all(hour) {
                    return format!("Every {n} minutes");
                }
            }
            if let Some(m) = num(min) {
                if all(hour) {
                    return format!("Every hour at :{m:02}");
                }
                if let Some(n) = step(hour) {
                    return format!("Every {n} hours at :{m:02}");
                }
                if let Some(h) = num(hour) {
                    return format!("Every day at {h:02}:{m:02} UTC");
                }
            }
        }
        if let (Some(m), Some(h)) = (num(min), num(hour)) {
            if all(dom) && all(month) {
                if let Some(d) = num(dow) {
                    let label = DAY_LABELS[(d % 7) as usize];
                    return format!("Every {label} at {h:02}:{m:02} UTC");
                }
            }
            if all(month) && all(dow) {
                if let Some(d) = num(dom) {
                    return format!("Day {d} of each month at {h:02}:{m:02} UTC");
                }
            }
        }
        "Custom schedule".to_string()
    }
}

fn bit(mask: u64, n: u32) -> bool {
    n < 64 && mask & (1u64 << n) != 0
}

fn parse_value(raw: &str, names: Option<(&[&str], u32)>, field: &str) -> Result<u32, String> {
    if let Ok(n) = raw.parse::<u32>() {
        return Ok(n);
    }
    if let Some((list, offset)) = names {
        let lower = raw.to_ascii_lowercase();
        if let Some(idx) = list.iter().position(|n| *n == lower) {
            return Ok(idx as u32 + offset);
        }
    }
    Err(format!("'{raw}' is not a valid {field}."))
}

fn parse_field(
    raw: &str,
    min: u32,
    max: u32,
    names: Option<(&[&str], u32)>,
    field: &str,
) -> Result<u64, String> {
    let mut mask = 0u64;
    for part in raw.split(',') {
        if part.is_empty() {
            return Err(format!("Empty value in the {field} field."));
        }
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let step = s
                    .parse::<u32>()
                    .map_err(|_| format!("'{s}' is not a valid step in the {field} field."))?;
                if step == 0 {
                    return Err(format!("The step in the {field} field must be at least 1."));
                }
                (r, step)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            (parse_value(a, names, field)?, parse_value(b, names, field)?)
        } else {
            let v = parse_value(range, names, field)?;
            // `5/15` means "from 5, every 15" in common cron implementations.
            (v, if part.contains('/') { max } else { v })
        };
        if lo < min || hi > max || lo > hi {
            return Err(format!(
                "'{part}' is out of range for the {field} field ({min}-{max})."
            ));
        }
        let mut v = lo;
        while v <= hi {
            mask |= 1u64 << v;
            v += step;
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap()
    }

    #[test]
    fn next_runs() {
        let c = CronSchedule::parse("0 2 * * *").unwrap();
        assert_eq!(c.next_after(at(2026, 12, 31, 1, 59)), Some(at(2026, 12, 31, 2, 0)));
        assert_eq!(c.next_after(at(2026, 12, 31, 2, 0)), Some(at(2027, 1, 1, 2, 0)));

        let c = CronSchedule::parse("0 */6 * * *").unwrap();
        assert_eq!(c.next_after(at(2026, 6, 1, 7, 30)), Some(at(2026, 6, 1, 12, 0)));

        let c = CronSchedule::parse("30 1 * * mon-fri").unwrap();
        // 2027-01-02 is a Saturday -> next is Monday the 4th.
        assert_eq!(c.next_after(at(2027, 1, 2, 0, 0)), Some(at(2027, 1, 4, 1, 30)));

        let c = CronSchedule::parse("0 0 29 feb *").unwrap();
        assert_eq!(c.next_after(at(2026, 3, 1, 0, 0)), Some(at(2028, 2, 29, 0, 0)));

        // Sunday as 7, and dom/dow OR semantics.
        let c = CronSchedule::parse("0 0 13 * 7").unwrap();
        assert_eq!(c.next_after(at(2027, 1, 1, 0, 0)), Some(at(2027, 1, 3, 0, 0)));
        assert_eq!(c.next_after(at(2027, 1, 10, 0, 0)), Some(at(2027, 1, 13, 0, 0)));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(CronSchedule::parse("").is_err());
        assert!(CronSchedule::parse("0 2 * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("0 0 31 feb *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
        assert!(CronSchedule::parse("@often").is_err());
        assert!(CronSchedule::parse_for_sync("* * * * *").is_err());
        assert!(CronSchedule::parse_for_sync("*/10 * * * *").is_err());
        assert!(CronSchedule::parse_for_sync("*/15 * * * *").is_ok());
    }

    #[test]
    fn templates_parse_and_describe() {
        for t in CRON_TEMPLATES {
            let c = CronSchedule::parse_for_sync(t.expr).unwrap();
            assert_eq!(c.describe(), t.label);
        }
        assert_eq!(CronSchedule::parse("@daily").unwrap().describe(), "Every day at 00:00 UTC");
        assert_eq!(CronSchedule::parse("15 */4 * * *").unwrap().describe(), "Every 4 hours at :15");
        assert_eq!(CronSchedule::parse("0 5 * * 3").unwrap().describe(), "Every Wednesday at 05:00 UTC");
        assert_eq!(CronSchedule::parse("0 5 1,15 * *").unwrap().describe(), "Custom schedule");
    }
}
