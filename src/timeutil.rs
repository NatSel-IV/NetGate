//! 本地时间与时间戳工具。
//!
//! 为了不引入额外第三方依赖，Windows 下直接调用 Win32 `GetLocalTime`。

#[derive(Clone, Copy, Debug, Default)]
pub struct LocalTime {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
}

#[cfg(windows)]
pub fn now_local() -> LocalTime {
    #[repr(C)]
    #[derive(Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }

    extern "system" {
        fn GetLocalTime(lp_system_time: *mut SystemTime);
    }

    let mut st = SystemTime::default();
    unsafe { GetLocalTime(&mut st) };
    LocalTime {
        year: st.year,
        month: st.month,
        day: st.day,
        hour: st.hour,
        minute: st.minute,
        second: st.second,
    }
}

/// 非 Windows 平台（仅用于交叉检查编译）回退到 UTC。
#[cfg(not(windows))]
pub fn now_local() -> LocalTime {
    let secs = now_ms() / 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    LocalTime {
        year: year as u16,
        month: month as u16,
        day: day as u16,
        hour: (rem / 3600) as u16,
        minute: ((rem % 3600) / 60) as u16,
        second: (rem % 60) as u16,
    }
}

#[cfg(not(windows))]
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    // Howard Hinnant 的 days -> (y, m, d) 算法，纪元 1970-01-01。
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn now_ms() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_millis() as i64,
        Err(_) => 0,
    }
}

/// `2026-12-13 15:04:05`
pub fn now_stamp() -> String {
    let t = now_local();
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.year, t.month, t.day, t.hour, t.minute, t.second
    )
}

/// `2026-12-13.log`
pub fn log_file_name() -> String {
    let t = now_local();
    format!("{:04}-{:02}-{:02}.log", t.year, t.month, t.day)
}
