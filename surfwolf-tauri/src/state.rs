//! Gemeinsamer Zustand der Anwendung und Ereignisse an die Oberflaeche.

use std::path::PathBuf;
use std::sync::{Mutex, RwLock};

use serde::Serialize;
use serde_json::json;
use tauri::{AppHandle, Emitter, Manager};

use crate::blocklist::Blocklist;
use crate::bookmarks::BookmarkStore;
use crate::logging;
use crate::settings::{Settings, WindowGeometry};
use crate::util::lock;

pub const MAIN_WINDOW: &str = "main";
pub const UI_WEBVIEW: &str = "ui";
pub const STATUS_WEBVIEW: &str = "status";
pub const TAB_PREFIX: &str = "tab-";
pub const POPUP_PREFIX: &str = "popup-";

pub const EVENT_TAB_UPDATED: &str = "tab-updated";
pub const EVENT_UI_ACTION: &str = "ui-action";
pub const EVENT_NOTICE: &str = "notice";
pub const EVENT_STATUS_TEXT: &str = "status-text";
pub const EVENT_STATUS_INFO: &str = "status-info";

#[derive(Default)]
pub struct TabRegistry {
    pub next_id: u32,
    pub active: Option<String>,
}

pub struct LayoutState {
    /// Hoehe von Tab-, Werkzeug- und Favoritenleiste; meldet die Oberflaeche selbst.
    pub chrome_height: f64,
    /// Oberflaeche fuellt das ganze Fenster (Favoritenverwaltung, Einstellungen, Dialoge).
    pub panel_open: bool,
    /// Eine Webseite zeigt ein Element im Vollbild (z. B. ein Video).
    pub page_fullscreen: bool,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub settings: Mutex<Settings>,
    pub bookmarks: Mutex<BookmarkStore>,
    pub blocklist: RwLock<Blocklist>,
    pub tabs: Mutex<TabRegistry>,
    pub layout: Mutex<LayoutState>,
    /// Hinweis vom Programmstart, den die Oberflaeche einmal anzeigt.
    pub start_notice: Mutex<Option<String>>,
    /// Was die Aufklappliste der Favoriten-Ordner zuletzt zeigen sollte.
    pub popup: Mutex<Option<crate::popup::PopupRequest>>,
    /// Letzte Fenstergroesse im nicht maximierten Zustand.
    pub geometry: Mutex<Option<WindowGeometry>>,
}

impl AppState {
    pub fn settings(&self) -> Settings {
        lock(&self.settings).clone()
    }

    pub fn is_blocked(&self, host: &str) -> bool {
        self.blocklist
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_blocked(host)
    }

    pub fn active_tab(&self) -> Option<String> {
        lock(&self.tabs).active.clone()
    }
}

/// Aktion, die die Oberflaeche ausfuehren soll (aus Menues, Tastenkuerzeln, Webseiten).
#[derive(Serialize, Clone)]
pub struct UiAction {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
}

pub fn emit<P: Serialize + Clone>(app: &AppHandle, target: &str, event: &str, payload: P) {
    if let Err(error) = app.emit_to(target, event, payload) {
        logging::warn(
            "Ereignis nicht zustellbar",
            json!({ "ereignis": event, "ursache": error.to_string() }),
        );
    }
}

pub fn send_action(app: &AppHandle, action: &str, arg: Option<String>) {
    let payload = UiAction { action: action.to_string(), arg };
    emit(app, UI_WEBVIEW, EVENT_UI_ACTION, payload);
}

/// Kurze Meldung in der Statusleiste und als Hinweis in der Werkzeugleiste.
pub fn notify(app: &AppHandle, message: &str, is_error: bool) {
    emit(app, UI_WEBVIEW, EVENT_NOTICE, json!({ "message": message, "isError": is_error }));
}

pub fn state(app: &AppHandle) -> &AppState {
    app.state::<AppState>().inner()
}

/// Befehle der App duerfen nur aus der eigenen Oberflaeche kommen, nie aus einem Webseiten-Tab.
pub fn ensure_ui(caller: &tauri::Webview) -> Result<(), String> {
    if caller.label() == UI_WEBVIEW {
        Ok(())
    } else {
        logging::warn("Befehl aus fremdem Bereich abgelehnt", json!({ "bereich": caller.label() }));
        Err("Dieser Aufruf ist nicht erlaubt.".to_string())
    }
}
