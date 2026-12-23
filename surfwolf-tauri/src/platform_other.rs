//! Ersatz fuer Systeme ohne WebView2 (Linux, macOS): nur das, was ueber
//! Tauri selbst moeglich ist. Sperren auf Anfrage-Ebene, Statustext und die
//! Erweiterung des Kontextmenues gibt es dort nicht.

use serde_json::json;
use tauri::{AppHandle, Webview};

use crate::logging;

#[derive(Clone, Copy)]
pub enum HistoryAction {
    Back,
    Forward,
    Stop,
}

pub fn configure_tab(_webview: &Webview, _strict: bool) {}

pub fn sync_block_filter(_app: &AppHandle, _domain: &str, _add: bool) {}

pub fn set_script_enabled(_webview: &Webview, _enabled: bool) {}

pub fn navigate_history(webview: &Webview, action: HistoryAction) {
    let script = match action {
        HistoryAction::Back => "history.back()",
        HistoryAction::Forward => "history.forward()",
        HistoryAction::Stop => "window.stop()",
    };
    if let Err(error) = webview.eval(script) {
        logging::warn("Verlauf nicht nutzbar", json!({ "ursache": error.to_string() }));
    }
}
