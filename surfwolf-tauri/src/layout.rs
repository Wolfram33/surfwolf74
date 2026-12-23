//! Aufteilung des Fensters: Oberflaeche oben, Webseite in der Mitte, Statusleiste unten.

use serde_json::json;
use tauri::window::WindowBuilder;
use tauri::webview::WebviewBuilder;
use tauri::{AppHandle, Manager, PhysicalPosition, PhysicalSize, Webview, WebviewUrl, Window};

use crate::logging;
use crate::settings::WindowGeometry;
use crate::state::{state, MAIN_WINDOW, STATUS_WEBVIEW, UI_WEBVIEW};
use crate::util::lock;

/// Hoehe der Statusleiste in logischen Pixeln; muss zu ui/css/status.css passen.
const STATUS_HEIGHT: f64 = 26.0;
const DEFAULT_CHROME_HEIGHT: f64 = 128.0;
const CHROME_HEIGHT_RANGE: (f64, f64) = (60.0, 240.0);
const DEFAULT_SIZE: (f64, f64) = (1280.0, 820.0);
const MIN_SIZE: (f64, f64) = (520.0, 360.0);
const START_ATTEMPTS: u32 = 8;
const START_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(500);

pub fn default_chrome_height() -> f64 {
    DEFAULT_CHROME_HEIGHT
}

pub fn main_window(app: &AppHandle) -> Option<Window> {
    app.get_window(MAIN_WINDOW)
}

fn place(webview: &Webview, x: i32, y: i32, width: u32, height: u32) {
    let result = webview
        .set_position(PhysicalPosition::new(x, y))
        .and_then(|_| webview.set_size(PhysicalSize::new(width, height)))
        .and_then(|_| webview.show());
    if let Err(error) = result {
        logging::warn(
            "Bereich nicht anpassbar",
            json!({ "bereich": webview.label(), "ursache": error.to_string() }),
        );
    }
}

fn hide(webview: &Webview) {
    if let Err(error) = webview.hide() {
        logging::warn(
            "Bereich nicht ausblendbar",
            json!({ "bereich": webview.label(), "ursache": error.to_string() }),
        );
    }
}

/// Ordnet Oberflaeche, aktiven Tab und Statusleiste neu an. Wird nach jeder
/// Aenderung von Fenstergroesse, Tab-Auswahl, Vollbild oder Leistenhoehe aufgerufen.
pub fn apply(app: &AppHandle) {
    let Some(window) = main_window(app) else {
        return;
    };
    let (Ok(size), Ok(scale)) = (window.inner_size(), window.scale_factor()) else {
        return;
    };
    let app_state = state(app);
    let (chrome_logical, panel_open, page_fullscreen) = {
        let layout = lock(&app_state.layout);
        (layout.chrome_height, layout.panel_open, layout.page_fullscreen)
    };
    let chrome = ((chrome_logical * scale).round() as u32).min(size.height);
    let status = ((STATUS_HEIGHT * scale).round() as u32).min(size.height - chrome);
    let tab = app_state.active_tab().and_then(|label| app.get_webview(&label));
    let ui = app.get_webview(UI_WEBVIEW);
    let status_bar = app.get_webview(STATUS_WEBVIEW);

    if page_fullscreen {
        ui.iter().chain(status_bar.iter()).for_each(hide);
        tab.iter().for_each(|view| place(view, 0, 0, size.width, size.height));
    } else if panel_open {
        tab.iter().chain(status_bar.iter()).for_each(hide);
        ui.iter().for_each(|view| place(view, 0, 0, size.width, size.height));
    } else {
        let content_height = size.height - chrome - status;
        ui.iter().for_each(|view| place(view, 0, 0, size.width, chrome));
        tab.iter().for_each(|view| place(view, 0, chrome as i32, size.width, content_height));
        status_bar.iter().for_each(|view| {
            place(view, 0, (size.height - status) as i32, size.width, status);
        });
    }
}

pub fn set_chrome_height(app: &AppHandle, height: f64) {
    if !height.is_finite() {
        return;
    }
    lock(&state(app).layout).chrome_height = height.clamp(CHROME_HEIGHT_RANGE.0, CHROME_HEIGHT_RANGE.1);
    apply(app);
}

pub fn set_panel_open(app: &AppHandle, open: bool) {
    lock(&state(app).layout).panel_open = open;
    apply(app);
    let focus_target = if open {
        app.get_webview(UI_WEBVIEW)
    } else {
        state(app).active_tab().and_then(|label| app.get_webview(&label))
    };
    if let Some(Err(error)) = focus_target.map(|view| view.set_focus()) {
        logging::warn("Fokus nicht setzbar", json!({ "ursache": error.to_string() }));
    }
}

/// Vollbild einer Webseite (Video) oder des ganzen Browsers (F11).
pub fn set_fullscreen(app: &AppHandle, fullscreen: bool, hide_chrome: bool) {
    let Some(window) = main_window(app) else {
        return;
    };
    lock(&state(app).layout).page_fullscreen = fullscreen && hide_chrome;
    if let Err(error) = window.set_fullscreen(fullscreen) {
        logging::warn("Vollbild nicht umschaltbar", json!({ "ursache": error.to_string() }));
    }
    apply(app);
}

pub fn toggle_window_fullscreen(app: &AppHandle) {
    let is_fullscreen = main_window(app)
        .and_then(|window| window.is_fullscreen().ok())
        .unwrap_or(false);
    set_fullscreen(app, !is_fullscreen, false);
}

/// Merkt sich Position und Groesse, solange das Fenster nicht maximiert ist.
/// So laesst sich die normale Groesse auch nach einem maximierten Beenden wiederherstellen.
pub fn remember_geometry(window: &Window) {
    let app = window.app_handle();
    let maximized = window.is_maximized().unwrap_or(false);
    let minimized = window.is_minimized().unwrap_or(false);
    let fullscreen = window.is_fullscreen().unwrap_or(false);
    if minimized || fullscreen {
        return;
    }
    let mut geometry = lock(&state(app).geometry);
    if maximized {
        if let Some(saved) = geometry.as_mut() {
            saved.maximized = true;
        }
        return;
    }
    if let (Ok(position), Ok(size), Ok(scale)) = (window.outer_position(), window.inner_size(), window.scale_factor()) {
        *geometry = Some(WindowGeometry {
            x: position.x,
            y: position.y,
            width: (f64::from(size.width) / scale).round() as u32,
            height: (f64::from(size.height) / scale).round() as u32,
            maximized: false,
        });
    }
}

/// Liegt die gespeicherte Position auf einem vorhandenen Bildschirm?
fn is_on_screen(window: &Window, geometry: &WindowGeometry) -> bool {
    window.available_monitors().unwrap_or_default().iter().any(|monitor| {
        let origin = monitor.position();
        let size = monitor.size();
        geometry.x + 80 > origin.x
            && geometry.x < origin.x + size.width as i32 - 80
            && geometry.y >= origin.y - 16
            && geometry.y < origin.y + size.height as i32 - 80
    })
}

/// Legt einen Bereich der eigenen Oberflaeche an. Direkt nach dem Beenden einer
/// frueheren Instanz gibt WebView2 den Datenordner noch nicht frei ("Ressource
/// wird bereits verwendet"); deshalb wird der Versuch kurz wiederholt.
fn add_app_view(window: &Window, label: &str, page: &str, size: PhysicalSize<u32>) -> tauri::Result<Webview> {
    let mut attempt = 1;
    loop {
        // Ohne Tauris eigene Datei-Ablage, sonst kaeme Ziehen und Ablegen (Tabs,
        // Favoriten) unter Windows nie in der Oberflaeche an.
        let builder = WebviewBuilder::new(label, WebviewUrl::App(page.into())).disable_drag_drop_handler();
        match window.add_child(builder, PhysicalPosition::new(0, 0), size) {
            Ok(webview) => return Ok(webview),
            Err(error) if attempt < START_ATTEMPTS => {
                logging::warn(
                    "Oberfläche noch nicht anlegbar, neuer Versuch",
                    json!({ "bereich": label, "versuch": attempt, "ursache": error.to_string() }),
                );
                std::thread::sleep(START_RETRY_DELAY);
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

pub fn create_main_window(app: &AppHandle, saved: Option<WindowGeometry>) -> tauri::Result<()> {
    let (width, height) = saved
        .map(|geometry| (f64::from(geometry.width), f64::from(geometry.height)))
        .filter(|(width, height)| *width >= MIN_SIZE.0 && *height >= MIN_SIZE.1)
        .unwrap_or(DEFAULT_SIZE);
    let window = WindowBuilder::new(app, MAIN_WINDOW)
        .title("SurfWolf74")
        .inner_size(width, height)
        .min_inner_size(MIN_SIZE.0, MIN_SIZE.1)
        .visible(false)
        .build()?;
    if let Some(geometry) = saved {
        if is_on_screen(&window, &geometry) {
            window.set_position(PhysicalPosition::new(geometry.x, geometry.y))?;
        }
        if geometry.maximized {
            window.maximize()?;
        }
    }
    let size = window.inner_size()?;
    add_app_view(&window, UI_WEBVIEW, "index.html", size)?;
    add_app_view(&window, STATUS_WEBVIEW, "status.html", PhysicalSize::new(size.width, 1))?;
    window.show()?;
    apply(app);
    Ok(())
}
