//! Zentrale Helfer: Zeitstempel, sicheres Schreiben, Aufraeumen alter Dateien.

use std::fmt::Display;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

use crate::logging;

const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Clone, Copy)]
pub struct DateTime {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

impl DateTime {
    pub fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Form fuer Dateinamen: JJJJ-MM-TT_HH-MM
    pub fn file_stamp(&self) -> String {
        format!("{}_{:02}-{:02}", self.date(), self.hour, self.minute)
    }

    pub fn iso_utc(&self) -> String {
        format!(
            "{}T{:02}:{:02}:{:02}Z",
            self.date(),
            self.hour,
            self.minute,
            self.second
        )
    }
}

pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Zerlegt Unix-Sekunden in ein UTC-Datum (Algorithmus "civil from days").
pub fn utc_from_unix(seconds: u64) -> DateTime {
    let days = (seconds / SECONDS_PER_DAY) as i64;
    let rest = (seconds % SECONDS_PER_DAY) as u32;
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 { month_index + 3 } else { month_index - 9 } as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    DateTime {
        year,
        month,
        day,
        hour: rest / 3_600,
        minute: rest % 3_600 / 60,
        second: rest % 60,
    }
}

pub fn utc_now() -> DateTime {
    utc_from_unix(unix_seconds())
}

/// Ortszeit fuer Dateinamen, die der Nutzer sieht.
#[cfg(windows)]
pub fn local_now() -> DateTime {
    // SAFETY: GetLocalTime hat keine Vorbedingungen und liefert eine Kopie.
    let time = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    DateTime {
        year: i64::from(time.wYear),
        month: u32::from(time.wMonth),
        day: u32::from(time.wDay),
        hour: u32::from(time.wHour),
        minute: u32::from(time.wMinute),
        second: u32::from(time.wSecond),
    }
}

#[cfg(not(windows))]
pub fn local_now() -> DateTime {
    utc_now()
}

/// Sperrt einen Mutex auch dann, wenn ein anderer Thread beim Halten abgestuerzt ist.
/// Die Daten sind einfache Werte, ein halbfertiger Zustand ist hier nicht moeglich.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Protokolliert die technische Ursache und liefert die Meldung fuer den Nutzer
/// (ohne Pfade oder interne Details).
pub fn user_error(user_message: &str, cause: impl Display) -> String {
    logging::warn(user_message, json!({ "ursache": cause.to_string() }));
    user_message.to_string()
}

/// Schreibt erst in eine Nachbardatei und benennt dann um. So bleibt bei einem
/// Absturz mitten im Schreiben die alte Datei erhalten.
pub fn write_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut temp_name = path.as_os_str().to_owned();
    temp_name.push(".neu");
    let temp_path = PathBuf::from(temp_name);
    fs::write(&temp_path, content)?;
    fs::rename(&temp_path, path)
}

fn modified_time(path: &Path) -> SystemTime {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .unwrap_or(UNIX_EPOCH)
}

/// Einzige Loeschlogik der App: entfernt Dateien mit passendem Namen, die aelter
/// als `max_age_days` sind. Die `keep_newest` juengsten bleiben immer erhalten.
/// Was sich nicht loeschen laesst, wird protokolliert und uebersprungen.
pub fn delete_old_files(
    dir: &Path,
    prefix: &str,
    suffix: &str,
    max_age_days: u64,
    keep_newest: usize,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, PathBuf)> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(prefix) && name.ends_with(suffix))
        })
        .map(|path| (modified_time(&path), path))
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));

    let max_age = Duration::from_secs(max_age_days * SECONDS_PER_DAY);
    let now = SystemTime::now();
    for (modified, path) in files.into_iter().skip(keep_newest) {
        let expired = now
            .duration_since(modified)
            .map(|age| age > max_age)
            .unwrap_or(false);
        if !expired {
            continue;
        }
        if let Err(error) = fs::remove_file(&path) {
            logging::warn(
                "Alte Datei konnte nicht gelöscht werden.",
                json!({ "datei": path.display().to_string(), "ursache": error.to_string() }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::utc_from_unix;

    #[test]
    fn zerlegt_unix_zeit() {
        let time = utc_from_unix(1_798_034_705); // 2026-12-23T14:05:05Z
        assert_eq!(time.iso_utc(), "2026-12-23T14:05:05Z");
        assert_eq!(utc_from_unix(0).iso_utc(), "1970-01-01T00:00:00Z");
        assert_eq!(utc_from_unix(951_782_400).date(), "2000-02-29");
    }
}
