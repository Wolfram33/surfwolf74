//! Rollendes Protokoll im Format JSON-Lines.
//!
//! Rotation, Komprimierung und Loeschung laufen beim Schreiben mit, damit das
//! Protokoll auch ohne geplante Aufgabe nie unbegrenzt waechst.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};

use crate::util::{self, delete_old_files, utc_from_unix, utc_now};

const LOG_NAME: &str = "surfwolf74.log";
const ROTATED_PREFIX: &str = "surfwolf74-";
const ROTATED_SUFFIX: &str = ".log.gz";
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
pub const LOG_RETENTION_DAYS: u64 = 30;

static LOG_DIR: OnceLock<Mutex<PathBuf>> = OnceLock::new();

/// Legt den Protokollordner fest. Davor geht alles nur auf die Konsole.
pub fn init(dir: PathBuf) {
    if let Err(error) = fs::create_dir_all(&dir) {
        eprintln!("[surfwolf74] Protokollordner nicht anlegbar: {error}");
        return;
    }
    let _ = LOG_DIR.set(Mutex::new(dir));
}

pub fn info(message: &str, context: Value) {
    write("INFO", message, context);
}

pub fn warn(message: &str, context: Value) {
    write("WARNING", message, context);
}

pub fn error(message: &str, context: Value) {
    write("ERROR", message, context);
}

/// Kurzform fuer den haeufigsten Fall: etwas ging schief, die App laeuft weiter.
pub fn failure(what: &str, cause: impl std::fmt::Display) {
    warn(what, json!({ "ursache": cause.to_string() }));
}

fn write(level: &str, message: &str, context: Value) {
    let line = json!({
        "zeit": utc_now().iso_utc(),
        "level": level,
        "nachricht": message,
        "kontext": context,
    })
    .to_string();
    let Some(dir_lock) = LOG_DIR.get() else {
        eprintln!("{line}");
        return;
    };
    let dir = util::lock(dir_lock);
    if let Err(error) = append(&dir, &line) {
        eprintln!("[surfwolf74] Protokoll nicht schreibbar ({error}): {line}");
    }
}

fn append(dir: &Path, line: &str) -> io::Result<()> {
    let path = dir.join(LOG_NAME);
    if needs_rotation(&path) {
        rotate(dir, &path);
    }
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{line}")
}

/// Rotiert bei 10 MB oder sobald die Datei von einem frueheren Tag stammt.
fn needs_rotation(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if meta.len() >= MAX_LOG_BYTES {
        return true;
    }
    let modified_day = meta
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| utc_from_unix(elapsed.as_secs()).date());
    meta.len() > 0 && modified_day.is_some_and(|day| day != utc_now().date())
}

fn rotate(dir: &Path, path: &Path) {
    let now = utc_now();
    let target = dir.join(format!(
        "{ROTATED_PREFIX}{}_{:02}-{:02}-{:02}{ROTATED_SUFFIX}",
        now.date(),
        now.hour,
        now.minute,
        now.second
    ));
    match compress(path, &target) {
        Ok(()) => {
            if let Err(error) = fs::remove_file(path) {
                eprintln!("[surfwolf74] Altes Protokoll nicht entfernbar: {error}");
            }
        }
        Err(error) => eprintln!("[surfwolf74] Protokoll nicht komprimierbar: {error}"),
    }
    delete_old_files(dir, ROTATED_PREFIX, ROTATED_SUFFIX, LOG_RETENTION_DAYS, 0);
}

fn compress(source: &Path, target: &Path) -> io::Result<()> {
    let mut input = File::open(source)?;
    let mut encoder = GzEncoder::new(File::create(target)?, Compression::default());
    io::copy(&mut input, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}
