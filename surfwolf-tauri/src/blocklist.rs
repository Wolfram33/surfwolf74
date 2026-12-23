//! Website-Sperrliste und Tracker-Muster des strikten Modus.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use tauri::Url;

use crate::logging;
use crate::util::{user_error, write_atomic};

const BLOCKLIST_FILE: &str = "gesperrte-websites.json";
const MAX_BLOCKED_SITES: usize = 5_000;

/// Werbe- und Tracking-Dienste, die der strikte Modus nicht laedt
/// (Vergleich gegen "host/pfad" der Anfrage).
pub const TRACKER_PATTERNS: [&str; 45] = [
    "doubleclick.net", "googlesyndication.com", "googletagmanager.com",
    "google-analytics.com", "adservice.google.com", "facebook.com/tr",
    "connect.facebook.net", "ads.yahoo.com", "ads.pubmatic.com",
    "scorecardresearch.com", "mathtag.com", "adnxs.com", "criteo.com",
    "taboola.com", "outbrain.com", "bing.com/ads", "twitter.com/i/ads",
    "amazon-adsystem.com", "quantserve.com", "bluekai.com",
    "rubiconproject.com", "yieldmo.com", "moatads.com", "adform.net",
    "openx.net", "casalemedia.com", "media.net", "smartadserver.com",
    "serving-sys.com", "siteimproveanalytics.com", "googletagservices.com",
    "googletag.com", "adroll.com", "adblade.com", "adzerk.net",
    "advertising.com", "contextweb.com", "exponential.com",
    "fastclick.net", "media6degrees.com", "quantcast.com",
    "revcontent.com", "adcolony.com", "adap.tv", "adtechus.com",
];

pub fn is_tracker(url: &Url) -> bool {
    let target = format!("{}{}", url.host_str().unwrap_or_default(), url.path());
    TRACKER_PATTERNS.iter().any(|pattern| target.contains(pattern))
}

#[derive(Default)]
pub struct Blocklist {
    path: PathBuf,
    domains: BTreeSet<String>,
}

/// Macht aus einer Eingabe ("https://www.Beispiel.de/seite") den Domainnamen
/// ("beispiel.de"). "www." entfaellt, damit die ganze Website gesperrt ist.
pub fn normalize_domain(input: &str) -> Result<String, String> {
    let invalid = || "Bitte eine gültige Domain eingeben (z. B. beispiel.de).".to_string();
    let text = input.trim().to_lowercase();
    let host = match Url::parse(&text) {
        Ok(url) if url.host_str().is_some() => url.host_str().unwrap_or_default().to_string(),
        _ => text.split('/').next().unwrap_or_default().to_string(),
    };
    let ascii = idna::domain_to_ascii(host.trim_start_matches("www.")).map_err(|_| invalid())?;
    let well_formed = ascii.contains('.')
        && ascii.len() <= 253
        && ascii.split('.').all(|label| {
            !label.is_empty() && label.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
        });
    if well_formed { Ok(ascii) } else { Err(invalid()) }
}

impl Blocklist {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(BLOCKLIST_FILE);
        let domains = fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Vec<String>>(&text).ok())
            .unwrap_or_default()
            .iter()
            .filter_map(|entry| normalize_domain(entry).ok())
            .collect();
        Self { path, domains }
    }

    pub fn list(&self) -> Vec<String> {
        self.domains.iter().cloned().collect()
    }

    /// Gesperrt ist die Domain selbst und jede ihrer Subdomains.
    pub fn is_blocked(&self, host: &str) -> bool {
        let host = host.to_lowercase();
        self.domains.iter().any(|domain| {
            host == *domain
                || host
                    .strip_suffix(domain.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&self.list())
            .map_err(|error| user_error("Die Sperrliste konnte nicht gespeichert werden.", error))?;
        write_atomic(&self.path, text.as_bytes()).map_err(|error| {
            user_error(
                "Die Sperrliste konnte nicht gespeichert werden. Die Änderung gilt nur, bis der Browser beendet wird.",
                error,
            )
        })
    }

    pub fn add(&mut self, input: &str) -> Result<String, String> {
        let domain = normalize_domain(input)?;
        if self.domains.contains(&domain) {
            return Err(format!("„{domain}“ ist bereits gesperrt."));
        }
        if self.domains.len() >= MAX_BLOCKED_SITES {
            return Err("Die Sperrliste ist voll. Bitte zuerst Einträge entfernen.".to_string());
        }
        self.domains.insert(domain.clone());
        logging::info("Website gesperrt", json!({ "domain": domain }));
        self.save().map(|_| domain)
    }

    pub fn remove(&mut self, domain: &str) -> Result<(), String> {
        if !self.domains.remove(domain) {
            return Err(format!("„{domain}“ steht nicht auf der Sperrliste."));
        }
        logging::info("Website entsperrt", json!({ "domain": domain }));
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_werden_vereinheitlicht() {
        assert_eq!(normalize_domain(" https://www.Beispiel.de/seite ").unwrap(), "beispiel.de");
        assert_eq!(normalize_domain("bücher.de").unwrap(), "xn--bcher-kva.de");
        assert!(normalize_domain("kein punkt").is_err());
        assert!(normalize_domain("").is_err());
    }

    #[test]
    fn sperre_gilt_fuer_subdomains_aber_nicht_fuer_namensteile() {
        let mut list = Blocklist::default();
        list.domains.insert("beispiel.de".into());
        assert!(list.is_blocked("beispiel.de"));
        assert!(list.is_blocked("www.Beispiel.de"));
        assert!(!list.is_blocked("keinbeispiel.de"));
        assert!(!list.is_blocked("beispiel.de.evil.com"));
    }

    #[test]
    fn tracker_werden_erkannt() {
        assert!(is_tracker(&Url::parse("https://stats.doubleclick.net/x.js").unwrap()));
        assert!(is_tracker(&Url::parse("https://www.facebook.com/tr?id=1").unwrap()));
        assert!(!is_tracker(&Url::parse("https://www.facebook.com/profil").unwrap()));
    }
}
