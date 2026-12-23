//! Tabs: je Tab eine WebView mit der Webseite, dazu Navigation und Schutzpruefungen.

use serde::Serialize;
use serde_json::json;
use tauri::webview::{NewWindowFeatures, NewWindowResponse, PageLoadEvent, WebviewBuilder};
use tauri::{
    AppHandle, Manager, PhysicalPosition, PhysicalSize, Url, Webview, WebviewUrl,
    WebviewWindowBuilder, Wry,
};

use crate::address::{
    self, describe_url, effective_host, is_allowed_url, resolve_input, UrlInfo, UrlWarning, BLANK_URL,
};
use crate::platform::{self, HistoryAction};
use crate::settings::Settings;
use crate::state::{
    emit, ensure_ui, notify, send_action, state, EVENT_STATUS_TEXT, EVENT_TAB_UPDATED,
    POPUP_PREFIX, STATUS_WEBVIEW, TAB_PREFIX, UI_WEBVIEW,
};
use crate::util::{lock, user_error};
use crate::{layout, logging};

const GPC_SCRIPT: &str = include_str!("inject/gpc.js");
const ANTI_FINGERPRINT_SCRIPT: &str = include_str!("inject/anti_fingerprint.js");
const INVERT_APPLY_SCRIPT: &str = include_str!("inject/invert_apply.js");
const INVERT_REMOVE_SCRIPT: &str = include_str!("inject/invert_remove.js");
const TAB_FAILED: &str = "Der Tab konnte nicht angelegt werden.";

#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
struct TabUpdate {
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    info: Option<UrlInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    loading: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    can_back: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    can_forward: Option<bool>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NavigateOutcome {
    /// Bei `false` wartet die Navigation auf die Bestaetigung der Warnung.
    navigated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<UrlWarning>,
}

fn send_update(app: &AppHandle, update: TabUpdate) {
    emit(app, UI_WEBVIEW, EVENT_TAB_UPDATED, update);
}

/// Adresswechsel und Verlaufsstand eines Tabs an die Oberflaeche melden.
pub fn report_location(app: &AppHandle, label: &str, source: &str, can_back: bool, can_forward: bool) {
    let info = Url::parse(source).ok().map(|url| describe_url(&url));
    let update = TabUpdate {
        label: label.to_string(),
        info,
        can_back: Some(can_back),
        can_forward: Some(can_forward),
        ..Default::default()
    };
    send_update(app, update);
}

/// Linkziel unter dem Mauszeiger: verdaechtige Adressen als Punycode und mit Warnung,
/// damit der Nutzer vor dem Klick sieht, wohin der Link wirklich fuehrt.
pub fn report_status_text(app: &AppHandle, text: &str) {
    let info = Url::parse(text).ok().filter(|url| url.has_host()).map(|url| describe_url(&url));
    let payload = match info {
        Some(info) => json!({ "text": info.display, "warn": info.warning.is_some() }),
        None => json!({ "text": text, "warn": false }),
    };
    emit(app, STATUS_WEBVIEW, EVENT_STATUS_TEXT, payload);
}

pub fn tab_webviews(app: &AppHandle) -> Vec<Webview> {
    app.webviews()
        .into_values()
        .filter(|webview| webview.label().starts_with(TAB_PREFIX))
        .collect()
}

fn tab_webview(app: &AppHandle, label: &str) -> Result<Webview, String> {
    if !label.starts_with(TAB_PREFIX) {
        return Err(user_error("Unbekannter Tab.", label));
    }
    app.get_webview(label)
        .ok_or_else(|| "Dieser Tab existiert nicht mehr.".to_string())
}

fn ensure_not_blocked(app: &AppHandle, url: &Url) -> Result<(), String> {
    match effective_host(url).filter(|host| state(app).is_blocked(host)) {
        Some(host) => Err(format!("Zugriff verweigert: {host} ist gesperrt.")),
        None => Ok(()),
    }
}

/// Entscheidet bei jeder Navigation einer Webseite, ob sie stattfinden darf.
fn guard_navigation(app: &AppHandle, url: &Url) -> bool {
    if !is_allowed_url(url) {
        logging::info("Navigation abgelehnt", json!({ "schema": url.scheme() }));
        return false;
    }
    match ensure_not_blocked(app, url) {
        Ok(()) => true,
        Err(message) => {
            notify(app, &message, true);
            false
        }
    }
}

/// Echte Popups (mit vorgegebener Groesse, z. B. Anmeldefenster) bleiben eigene
/// Fenster, damit die oeffnende Seite mit ihnen sprechen kann. Der Titel zeigt
/// immer den echten Servernamen.
fn open_popup(app: &AppHandle, features: NewWindowFeatures) -> NewWindowResponse<Wry> {
    let label = {
        let mut tabs = lock(&state(app).tabs);
        tabs.next_id += 1;
        format!("{POPUP_PREFIX}{}", tabs.next_id)
    };
    let guard_app = app.clone();
    let blank = Url::parse(BLANK_URL).expect("BLANK_URL ist eine gültige Konstante");
    let built = WebviewWindowBuilder::new(app, &label, WebviewUrl::External(blank))
        .window_features(features)
        .disable_drag_drop_handler()
        .title("SurfWolf74")
        .on_navigation(move |url| guard_navigation(&guard_app, url))
        .on_document_title_changed(|window, title| {
            let host = window.url().ok().as_ref().and_then(effective_host).unwrap_or_default();
            if let Err(error) = window.set_title(&format!("{host} – {title}")) {
                logging::failure("Fenstertitel nicht setzbar", error);
            }
        })
        .build();
    match built {
        Ok(window) => NewWindowResponse::Create { window },
        Err(error) => {
            logging::failure("Popup nicht anlegbar", error);
            NewWindowResponse::Deny
        }
    }
}

/// Links, die ein neues Fenster verlangen, werden als neuer Tab geoeffnet.
/// Das Anlegen uebernimmt die Oberflaeche, damit die Tab-Liste dort stimmt.
fn handle_new_window(app: &AppHandle, url: Url, features: NewWindowFeatures) -> NewWindowResponse<Wry> {
    if !guard_navigation(app, &url) {
        return NewWindowResponse::Deny;
    }
    if features.size().is_some() {
        return open_popup(app, features);
    }
    send_action(app, "open-tab", Some(url.to_string()));
    NewWindowResponse::Deny
}

fn handle_page_load(webview: &Webview, url: &Url, started: bool) {
    let app = webview.app_handle();
    if started && state(app).settings().invert_colors {
        if let Err(error) = webview.eval(INVERT_APPLY_SCRIPT) {
            logging::failure("Farben nicht invertierbar", error);
        }
    }
    let update = TabUpdate {
        label: webview.label().to_string(),
        info: Some(describe_url(url)),
        loading: Some(started),
        ..Default::default()
    };
    send_update(app, update);
}

fn tab_builder(app: &AppHandle, label: &str, url: Url, settings: &Settings) -> WebviewBuilder<Wry> {
    let guard_app = app.clone();
    let window_app = app.clone();
    let mut builder = WebviewBuilder::new(label, WebviewUrl::External(url))
        .devtools(true)
        // Webseiten sollen Ziehen und Ablegen selbst behandeln (Datei-Upload per Ziehen, Web-Apps).
        .disable_drag_drop_handler()
        .initialization_script_for_all_frames(GPC_SCRIPT)
        .on_navigation(move |url| guard_navigation(&guard_app, url))
        .on_new_window(move |url, features| handle_new_window(&window_app, url, features))
        .on_document_title_changed(|webview, title| {
            let update = TabUpdate { label: webview.label().to_string(), title: Some(title), ..Default::default() };
            send_update(webview.app_handle(), update);
        })
        .on_page_load(|webview, payload| {
            handle_page_load(&webview, payload.url(), matches!(payload.event(), PageLoadEvent::Started));
        });
    if !settings.js_enabled {
        builder = builder.disable_javascript();
    }
    if settings.strict_mode {
        // Privates Profil: Cookies, Cache und Verlauf enden mit dem letzten strikten Tab.
        builder = builder
            .incognito(true)
            .initialization_script_for_all_frames(ANTI_FINGERPRINT_SCRIPT);
    }
    if settings.invert_colors {
        builder = builder.initialization_script_for_all_frames(INVERT_APPLY_SCRIPT);
    }
    builder
}

/// Zeigt den gewaehlten Tab und blendet alle anderen aus.
pub fn activate(app: &AppHandle, label: &str) {
    lock(&state(app).tabs).active = Some(label.to_string());
    for webview in tab_webviews(app).iter().filter(|webview| webview.label() != label) {
        if let Err(error) = webview.hide() {
            logging::failure("Tab nicht ausblendbar", error);
        }
    }
    layout::apply(app);
    report_status_text(app, "");
}

pub fn create_tab(app: &AppHandle, url: Url, select: bool) -> Result<String, String> {
    let app_state = state(app);
    let settings = app_state.settings();
    let label = {
        let mut tabs = lock(&app_state.tabs);
        tabs.next_id += 1;
        format!("{TAB_PREFIX}{}", tabs.next_id)
    };
    let window = layout::main_window(app).ok_or_else(|| user_error(TAB_FAILED, "Fenster fehlt"))?;
    let size = window.inner_size().unwrap_or(PhysicalSize::new(1280, 800));
    let webview = window
        .add_child(tab_builder(app, &label, url, &settings), PhysicalPosition::new(0, 0), size)
        .map_err(|error| user_error(TAB_FAILED, error))?;
    if let Err(error) = webview.hide().and_then(|_| webview.set_zoom(settings.zoom)) {
        logging::failure("Tab nicht vollständig eingerichtet", error);
    }
    platform::configure_tab(&webview, settings.strict_mode);
    if select {
        activate(app, &label);
    }
    Ok(label)
}

/// Legt alle Tabs neu an (noetig beim Wechsel des Schutzmodus, weil das Profil
/// einer WebView nachtraeglich nicht geaendert werden kann). Liefert alt -> neu.
pub fn rebuild_tabs(app: &AppHandle) -> Vec<(String, String)> {
    let active = state(app).active_tab();
    let mut relabel = Vec::new();
    for webview in tab_webviews(app) {
        let old_label = webview.label().to_string();
        let url = webview
            .url()
            .ok()
            .filter(is_allowed_url)
            .unwrap_or_else(|| Url::parse(BLANK_URL).expect("BLANK_URL ist eine gültige Konstante"));
        if let Err(error) = webview.close() {
            logging::failure("Tab nicht schließbar", error);
        }
        if let Ok(new_label) = create_tab(app, url, false) {
            relabel.push((old_label, new_label));
        }
    }
    let new_active = relabel
        .iter()
        .find(|(old_label, _)| Some(old_label) == active.as_ref())
        .or(relabel.first());
    if let Some((_, label)) = new_active {
        activate(app, label);
    }
    relabel
}

pub fn apply_zoom(app: &AppHandle, zoom: f64) {
    for webview in tab_webviews(app) {
        if let Err(error) = webview.set_zoom(zoom) {
            logging::failure("Zoom nicht setzbar", error);
        }
    }
}

pub fn apply_invert(app: &AppHandle, enabled: bool) {
    let script = if enabled { INVERT_APPLY_SCRIPT } else { INVERT_REMOVE_SCRIPT };
    for webview in tab_webviews(app) {
        if let Err(error) = webview.eval(script) {
            logging::failure("Farben nicht umschaltbar", error);
        }
    }
}

/// JavaScript wirkt ab dem naechsten Seitenaufruf, deshalb laden alle Tabs neu.
pub fn apply_javascript(app: &AppHandle, enabled: bool) {
    for webview in tab_webviews(app) {
        platform::set_script_enabled(&webview, enabled);
        if let Err(error) = webview.reload() {
            logging::failure("Tab nicht neu ladbar", error);
        }
    }
}

/// Schickt Tabs, die gerade eine frisch gesperrte Website zeigen, auf eine leere Seite.
pub fn leave_blocked_site(app: &AppHandle) {
    let blank = Url::parse(BLANK_URL).expect("BLANK_URL ist eine gültige Konstante");
    for webview in tab_webviews(app) {
        let shows_blocked = webview.url().ok().is_some_and(|url| ensure_not_blocked(app, &url).is_err());
        if shows_blocked {
            if let Err(error) = webview.navigate(blank.clone()) {
                logging::failure("Gesperrte Seite nicht verlassbar", error);
            }
        }
    }
}

fn home_url(app: &AppHandle) -> Url {
    Url::parse(&state(app).settings().home_url)
        .unwrap_or_else(|_| Url::parse(address::DEFAULT_HOME_URL).expect("DEFAULT_HOME_URL ist eine gültige Konstante"))
}

// Alle Befehle sind `async`: Sie laufen dadurch nicht auf dem Hauptthread,
// auf dem das Anlegen einer WebView unter Windows haengen bliebe.

/// `search` erzwingt eine Websuche, auch wenn der Text wie eine Adresse aussieht (markierter Text).
#[tauri::command]
pub async fn tab_open(caller: Webview, app: AppHandle, input: Option<String>, background: Option<bool>, search: Option<bool>) -> Result<String, String> {
    ensure_ui(&caller)?;
    let url = match input.as_deref() {
        Some(text) if search.unwrap_or(false) => address::search_url(text.trim()),
        Some(text) => resolve_input(text)?,
        None => home_url(&app),
    };
    ensure_not_blocked(&app, &url)?;
    create_tab(&app, url, !background.unwrap_or(false))
}

#[tauri::command]
pub async fn tab_select(caller: Webview, app: AppHandle, label: String) -> Result<(), String> {
    ensure_ui(&caller)?;
    let webview = tab_webview(&app, &label)?;
    activate(&app, &label);
    if let Err(error) = webview.set_focus() {
        logging::failure("Fokus nicht setzbar", error);
    }
    Ok(())
}

#[tauri::command]
pub async fn tab_close(caller: Webview, app: AppHandle, label: String) -> Result<(), String> {
    ensure_ui(&caller)?;
    let webview = tab_webview(&app, &label)?;
    {
        let mut tabs = lock(&state(&app).tabs);
        if tabs.active.as_deref() == Some(label.as_str()) {
            tabs.active = None;
        }
    }
    webview
        .close()
        .map_err(|error| user_error("Der Tab konnte nicht geschlossen werden.", error))
}

/// Laedt eine eingetippte Adresse. Verdaechtige Adressen werden erst nach
/// ausdruecklicher Bestaetigung (`confirmed`) geoeffnet.
#[tauri::command]
pub async fn tab_navigate(caller: Webview, app: AppHandle, label: String, input: String, confirmed: bool) -> Result<NavigateOutcome, String> {
    ensure_ui(&caller)?;
    let webview = tab_webview(&app, &label)?;
    let url = resolve_input(&input)?;
    ensure_not_blocked(&app, &url)?;
    let warning = describe_url(&url).warning;
    if warning.is_some() && !confirmed {
        return Ok(NavigateOutcome { navigated: false, warning });
    }
    webview
        .navigate(url)
        .map_err(|error| user_error("Die Seite konnte nicht geöffnet werden.", error))?;
    if let Err(error) = webview.set_focus() {
        logging::failure("Fokus nicht setzbar", error);
    }
    Ok(NavigateOutcome { navigated: true, warning: None })
}

fn open_external(webview: &Webview) -> Result<(), String> {
    let url = webview.url().map_err(|error| user_error("Die Adresse ist nicht lesbar.", error))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Diese Seite lässt sich nicht im Standardbrowser öffnen.".to_string());
    }
    tauri_plugin_opener::open_url(url.as_str(), None::<&str>)
        .map_err(|error| user_error("Der Standardbrowser konnte nicht gestartet werden.", error))
}

#[tauri::command]
pub async fn tab_command(caller: Webview, app: AppHandle, label: String, action: String) -> Result<(), String> {
    ensure_ui(&caller)?;
    let webview = tab_webview(&app, &label)?;
    let failed = |error: tauri::Error| user_error("Die Aktion ist fehlgeschlagen.", error);
    match action.as_str() {
        "back" => platform::navigate_history(&webview, HistoryAction::Back),
        "forward" => platform::navigate_history(&webview, HistoryAction::Forward),
        "stop" => platform::navigate_history(&webview, HistoryAction::Stop),
        "reload" => webview.reload().map_err(failed)?,
        "home" => webview.navigate(home_url(&app)).map_err(failed)?,
        "print" => webview.print().map_err(failed)?,
        "devtools" => webview.open_devtools(),
        "external" => open_external(&webview)?,
        other => return Err(user_error("Unbekannte Aktion.", other)),
    }
    Ok(())
}
