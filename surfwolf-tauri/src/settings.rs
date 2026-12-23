//! Einstellungen: laden, pruefen, speichern.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tauri::Url;

use crate::address::DEFAULT_HOME_URL;
use crate::logging;
use crate::util::{user_error, write_atomic};

const SETTINGS_FILE: &str = "einstellungen.json";
pub const ZOOM_MIN: f64 = 0.5;
pub const ZOOM_MAX: f64 = 2.0;
pub const ZOOM_STEP: f64 = 0.1;
/// Farbwelten der Oberflaeche; die Farbwerte selbst stehen in ui/css/tokens.css.
pub const ACCENTS: [&str; 8] = [
    "bernstein", "ozean", "wald", "beere", "koralle", "flieder", "mint", "graphit",
];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub js_enabled: bool,
    pub strict_mode: bool,
    pub dark_mode: bool,
    pub invert_colors: bool,
    pub accent: String,
    pub zoom: f64,
    pub home_url: String,
    pub show_bookmarks_bar: bool,
    pub window: Option<WindowGeometry>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            js_enabled: true,
            strict_mode: false,
            dark_mode: true,
            invert_colors: false,
            accent: ACCENTS[0].to_string(),
            zoom: 1.0,
            home_url: DEFAULT_HOME_URL.to_string(),
            show_bookmarks_bar: true,
            window: None,
        }
    }
}

/// Aenderungen aus der Oberflaeche; nur gesetzte Felder werden uebernommen.
#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SettingsPatch {
    pub js_enabled: Option<bool>,
    pub strict_mode: Option<bool>,
    pub dark_mode: Option<bool>,
    pub invert_colors: Option<bool>,
    pub accent: Option<String>,
    pub zoom: Option<f64>,
    pub home_url: Option<String>,
    pub show_bookmarks_bar: Option<bool>,
}

fn file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETTINGS_FILE)
}

fn valid_home_url(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    Url::parse(&candidate)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some())
        .map(|url| url.to_string())
}

impl Settings {
    /// Laedt die Einstellungen; fehlt die Datei oder ist sie unlesbar, gelten die Standardwerte.
    pub fn load(data_dir: &Path) -> Self {
        let path = file_path(data_dir);
        let mut settings = match fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|error| {
                logging::warn(
                    "Einstellungen unlesbar, Standardwerte werden genutzt.",
                    json!({ "ursache": error.to_string() }),
                );
                Settings::default()
            }),
            Err(_) => Settings::default(),
        };
        settings.sanitize();
        settings
    }

    /// Bringt alle Werte in den erlaubten Bereich (auch nach Handaenderungen an der Datei).
    fn sanitize(&mut self) {
        let zoom = if self.zoom.is_finite() { self.zoom } else { 1.0 };
        self.zoom = (zoom.clamp(ZOOM_MIN, ZOOM_MAX) * 10.0).round() / 10.0;
        if !ACCENTS.contains(&self.accent.as_str()) {
            self.accent = ACCENTS[0].to_string();
        }
        self.home_url =
            valid_home_url(&self.home_url).unwrap_or_else(|| DEFAULT_HOME_URL.to_string());
    }

    pub fn apply(&mut self, patch: SettingsPatch) -> Result<(), String> {
        if let Some(home) = &patch.home_url {
            self.home_url = valid_home_url(home).ok_or_else(|| {
                "Die Startseite muss eine gültige Webadresse sein (z. B. https://duckduckgo.com)."
                    .to_string()
            })?;
        }
        if let Some(accent) = patch.accent {
            if !ACCENTS.contains(&accent.as_str()) {
                return Err(user_error("Diese Farbwelt gibt es nicht.", accent));
            }
            self.accent = accent;
        }
        self.js_enabled = patch.js_enabled.unwrap_or(self.js_enabled);
        self.strict_mode = patch.strict_mode.unwrap_or(self.strict_mode);
        self.dark_mode = patch.dark_mode.unwrap_or(self.dark_mode);
        self.invert_colors = patch.invert_colors.unwrap_or(self.invert_colors);
        self.show_bookmarks_bar = patch.show_bookmarks_bar.unwrap_or(self.show_bookmarks_bar);
        self.zoom = patch.zoom.unwrap_or(self.zoom);
        self.sanitize();
        Ok(())
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|error| user_error("Die Einstellungen konnten nicht gespeichert werden.", error))?;
        write_atomic(&file_path(data_dir), text.as_bytes()).map_err(|error| {
            user_error(
                "Die Einstellungen konnten nicht gespeichert werden. Bitte Schreibrechte und freien Speicherplatz prüfen.",
                error,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn werte_bleiben_im_erlaubten_bereich() {
        let mut settings = Settings::default();
        let patch = SettingsPatch { zoom: Some(9.0), ..Default::default() };
        settings.apply(patch).unwrap();
        assert_eq!(settings.zoom, ZOOM_MAX);
        let bad_accent = SettingsPatch { accent: Some("pink".into()), ..Default::default() };
        assert!(settings.apply(bad_accent).is_err());
        let bad_home = SettingsPatch { home_url: Some("file:///c:/".into()), ..Default::default() };
        assert!(settings.apply(bad_home).is_err());
        let home = SettingsPatch { home_url: Some("example.org".into()), ..Default::default() };
        settings.apply(home).unwrap();
        assert_eq!(settings.home_url, "https://example.org/");
    }
}
