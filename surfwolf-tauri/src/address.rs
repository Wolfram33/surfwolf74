//! Adressen: Eingabe auswerten, erlaubte Ziele pruefen, sichere Anzeige erzeugen.

use serde::Serialize;
use tauri::Url;

use crate::homograph::homograph_reason;
use crate::util::user_error;

pub const DEFAULT_HOME_URL: &str = "https://duckduckgo.com/";
const SEARCH_URL: &str = "https://duckduckgo.com/";
pub const BLANK_URL: &str = "about:blank";
pub const VIEW_SOURCE_PREFIX: &str = "view-source:";
/// Host, unter dem Tauri die eigene Oberflaeche ausliefert. Webseiten-Tabs
/// duerfen dorthin nicht navigieren, sonst liefe dort Code mit App-Rechten.
const APP_HOST: &str = "tauri.localhost";
/// Schemata, die in Unterrahmen oder ueber das System harmlos sind.
const PASSIVE_SCHEMES: [&str; 5] = ["about", "data", "blob", "mailto", "tel"];

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct UrlWarning {
    pub reason: String,
    pub real_host: String,
}

/// Wie eine Adresse dem Nutzer gezeigt wird.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct UrlInfo {
    pub url: String,
    pub display: String,
    pub secure: bool,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<UrlWarning>,
}

fn is_web_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.host_str() != Some(APP_HOST)
}

/// Seite, deren Quelltext eine "view-source:"-Adresse zeigt.
pub fn view_source_target(url: &Url) -> Option<Url> {
    let inner = url.as_str().strip_prefix(VIEW_SOURCE_PREFIX)?;
    Url::parse(inner).ok().filter(is_web_url)
}

/// Darf ein Tab diese Adresse laden?
pub fn is_allowed_url(url: &Url) -> bool {
    is_web_url(url)
        || PASSIVE_SCHEMES.contains(&url.scheme())
        || view_source_target(url).is_some()
}

/// Host, der fuer Sperrliste und Anzeige zaehlt (auch bei Quelltext-Ansicht).
pub fn effective_host(url: &Url) -> Option<String> {
    let target = view_source_target(url);
    target
        .as_ref()
        .unwrap_or(url)
        .host_str()
        .map(str::to_lowercase)
}

/// Macht aus der Eingabe in der Adressleiste eine Adresse oder eine Suche.
pub fn resolve_input(input: &str) -> Result<Url, String> {
    let text = input.trim();
    if text.is_empty() {
        return Err("Bitte eine Adresse oder einen Suchbegriff eingeben.".to_string());
    }
    let has_scheme =
        text.contains("://") || text == BLANK_URL || text.starts_with(VIEW_SOURCE_PREFIX);
    let looks_like_host = !text.contains(char::is_whitespace)
        && (text.contains('.') || text.starts_with("localhost"));

    let parsed = if has_scheme {
        Url::parse(text)
    } else if looks_like_host {
        Url::parse(&format!("https://{text}"))
    } else {
        return Ok(search_url(text));
    };
    match parsed {
        Ok(url) if is_web_url(&url) || url.as_str() == BLANK_URL || view_source_target(&url).is_some() => Ok(url),
        Ok(url) => Err(user_error(
            "Diese Art von Adresse wird nicht unterstützt.",
            url.scheme(),
        )),
        // "C++ lernen.de" und Aehnliches ist keine Adresse, sondern eine Suche.
        Err(_) => Ok(search_url(text)),
    }
}

pub fn search_url(text: &str) -> Url {
    Url::parse_with_params(SEARCH_URL, [("q", text)])
        .unwrap_or_else(|_| Url::parse(SEARCH_URL).expect("SEARCH_URL ist eine gültige Konstante"))
}

fn warning_for(url: &Url, unicode_host: &str, ascii_host: &str) -> Option<UrlWarning> {
    let reason = if let Some(reason) = homograph_reason(unicode_host) {
        format!("Der Name {reason}.")
    } else if !url.username().is_empty() || url.password().is_some() {
        "Vor der eigentlichen Adresse steht ein Benutzername. Der echte Server ist der Teil nach dem @-Zeichen."
            .to_string()
    } else {
        return None;
    };
    Some(UrlWarning {
        reason,
        real_host: ascii_host.to_string(),
    })
}

/// Anzeigetext und Warnung fuer Adress- und Statusleiste. Verdaechtige Hosts
/// erscheinen als Punycode. Anmeldedaten vor dem Host werden nie angezeigt,
/// aber gemeldet, weil sie den echten Server hinter einem bekannten Namen
/// verstecken (https://bank.de@betrug.example/).
pub fn describe_url(url: &Url) -> UrlInfo {
    let target = view_source_target(url);
    let page = target.as_ref().unwrap_or(url);
    let ascii_host = page.host_str().unwrap_or_default().to_string();
    let (unicode_host, _) = idna::domain_to_unicode(&ascii_host);
    let warning = warning_for(page, &unicode_host, &ascii_host);

    let mut shown = page.clone();
    // Fehler bedeuten nur: Das Schema kennt keine Anmeldedaten, also ist nichts zu entfernen.
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    let mut display = shown.to_string();
    if warning.is_none() && unicode_host != ascii_host && !ascii_host.is_empty() {
        display = display.replacen(&ascii_host, &unicode_host, 1);
    }
    if target.is_some() {
        display.insert_str(0, VIEW_SOURCE_PREFIX);
    }
    if url.as_str() == BLANK_URL {
        display.clear();
    }
    UrlInfo {
        url: url.to_string(),
        display,
        secure: page.scheme() == "https",
        host: ascii_host,
        warning,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eingabe_wird_adresse_oder_suche() {
        assert_eq!(resolve_input("example.com").unwrap().as_str(), "https://example.com/");
        assert_eq!(resolve_input("http://a.de/x").unwrap().as_str(), "http://a.de/x");
        assert!(resolve_input("tom & jerry").unwrap().as_str().contains("q=tom+%26+jerry"));
        assert!(resolve_input("wetter").unwrap().as_str().starts_with(SEARCH_URL));
        assert!(resolve_input("file:///c:/x").is_err());
        assert!(resolve_input("https://tauri.localhost/").is_err());
        assert!(resolve_input("   ").is_err());
    }

    #[test]
    fn anzeige_ohne_anmeldedaten_mit_warnung() {
        let info = describe_url(&Url::parse("https://bank.de@betrug.example/").unwrap());
        assert_eq!(info.display, "https://betrug.example/");
        assert_eq!(info.warning.unwrap().real_host, "betrug.example");
    }

    #[test]
    fn anzeige_idn() {
        let ok = describe_url(&Url::parse("https://bücher.de/").unwrap());
        assert_eq!(ok.display, "https://bücher.de/");
        assert!(ok.warning.is_none());
        let fake = describe_url(&Url::parse("https://amαzon.com/").unwrap());
        assert!(fake.display.contains("xn--"));
        assert!(fake.warning.is_some());
    }

    #[test]
    fn quelltext_adressen() {
        let url = Url::parse("view-source:https://example.com/a").unwrap();
        assert!(is_allowed_url(&url));
        assert_eq!(effective_host(&url).as_deref(), Some("example.com"));
        assert!(!is_allowed_url(&Url::parse("view-source:file:///c:/x").unwrap()));
        assert_eq!(describe_url(&url).display, "view-source:https://example.com/a");
    }
}
