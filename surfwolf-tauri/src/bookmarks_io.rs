//! Import und Export von Favoriten.
//!
//! Gelesen werden das HTML-Format von Chrome, Edge und Firefox, die JSON-Sicherung
//! von Firefox, die Dateien der Python-Version von SurfWolf74 sowie die eigene
//! Datei favoriten.json.

use serde_json::Value;

use crate::bookmarks::{Node, MAX_NODES};
use crate::util::user_error;

const MAX_IMPORT_BYTES: usize = 10 * 1024 * 1024;
const MAX_DEPTH: usize = 32;

/// Eintrag aus einer Importdatei; ohne `url` ist es ein Ordner.
#[derive(Debug, Default)]
pub struct ImportNode {
    pub title: String,
    pub url: Option<String>,
    pub children: Vec<ImportNode>,
}

impl ImportNode {
    pub fn bookmark(title: &str, url: &str) -> Self {
        Self { title: title.to_string(), url: Some(url.to_string()), children: Vec::new() }
    }

    fn folder(title: String, children: Vec<ImportNode>) -> Self {
        Self { title, url: None, children }
    }
}

pub fn parse_import(file_name: &str, content: &str) -> Result<Vec<ImportNode>, String> {
    if content.len() > MAX_IMPORT_BYTES {
        return Err("Die Datei ist zu groß (höchstens 10 MB).".to_string());
    }
    let lowered_name = file_name.to_lowercase();
    let looks_like_json = lowered_name.ends_with(".json") || content.trim_start().starts_with(['{', '[']);
    if looks_like_json {
        let value: Value = serde_json::from_str(content)
            .map_err(|error| user_error("Die Datei ist keine gültige Favoriten-Datei.", error))?;
        return json_nodes(&value, 0)
            .ok_or_else(|| "Die Datei hat kein bekanntes Favoriten-Format.".to_string());
    }
    Ok(parse_html(content))
}

fn text_field<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| value.get(key).and_then(Value::as_str))
}

/// Versteht: Liste von {name,url}, {"bookmarks": {name: url}}, das eigene Format
/// und die Firefox-Sicherung (Wurzelobjekt mit "children", Adressen im Feld "uri").
fn json_nodes(value: &Value, depth: usize) -> Option<Vec<ImportNode>> {
    if depth > MAX_DEPTH {
        return Some(Vec::new());
    }
    if let Some(map) = value.get("bookmarks").and_then(Value::as_object) {
        let nodes = map
            .iter()
            .filter_map(|(name, url)| url.as_str().map(|url| ImportNode::bookmark(name, url)))
            .collect();
        return Some(nodes);
    }
    let list = value
        .as_array()
        .or_else(|| value.get("items").and_then(Value::as_array))
        .or_else(|| value.get("children").and_then(Value::as_array))?;
    let nodes = list
        .iter()
        .filter_map(|entry| {
            let title = text_field(entry, &["title", "name"]).filter(|title| !title.trim().is_empty());
            let url = text_field(entry, &["url", "uri"]);
            match entry.get("children") {
                // Leere Ordner (bei Firefox z. B. "Mobile Lesezeichen") bringen nichts mit.
                Some(children) => Some(json_nodes(children, depth + 1)?)
                    .filter(|inner| !inner.is_empty())
                    .map(|inner| ImportNode::folder(title.unwrap_or("Ordner").to_string(), inner)),
                // Ohne Adresse ist es ein Trennstrich oder ein leerer Ordner.
                None => url.map(|url| ImportNode::bookmark(title.unwrap_or(url), url)),
            }
        })
        .collect();
    Some(nodes)
}

fn decode_entities(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn encode_entities(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Wert eines Attributs in einem Tag, z. B. HREF="…".
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lowered = tag.to_ascii_lowercase();
    let start = lowered.find(&format!("{name}=\""))? + name.len() + 2;
    let end = tag[start..].find('"')? + start;
    Some(decode_entities(&tag[start..end]))
}

/// Liest das Netscape-Lesezeichenformat: <H3> benennt einen Ordner, das folgende
/// <DL> enthaelt dessen Inhalt, <A HREF> ist ein Eintrag.
fn parse_html(content: &str) -> Vec<ImportNode> {
    let mut levels: Vec<(Option<String>, Vec<ImportNode>)> = vec![(None, Vec::new())];
    let mut pending_folder: Option<String> = None;
    let mut total = 0;
    let mut rest = content;
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>').map(|offset| offset + open) else {
            break;
        };
        let tag = &rest[open + 1..close];
        let after = &rest[close + 1..];
        let inner_text = || decode_entities(after.split('<').next().unwrap_or_default().trim());
        let name = tag.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        match name.as_str() {
            "h3" => pending_folder = Some(inner_text()),
            "dl" if levels.len() <= MAX_DEPTH => levels.push((pending_folder.take(), Vec::new())),
            "/dl" if levels.len() > 1 => close_level(&mut levels),
            "a" if total < MAX_NODES => {
                if let Some(url) = attribute(tag, "href") {
                    total += 1;
                    let entry = ImportNode { title: inner_text(), url: Some(url), children: Vec::new() };
                    if let Some((_, items)) = levels.last_mut() {
                        items.push(entry);
                    }
                }
            }
            _ => {}
        }
        rest = after;
    }
    while levels.len() > 1 {
        close_level(&mut levels);
    }
    levels.pop().map(|(_, items)| items).unwrap_or_default()
}

/// Schliesst die innerste Ebene: mit Namen wird sie ein Ordner, ohne Namen
/// (aeusserstes <DL>) gehen ihre Eintraege direkt in die Ebene darueber.
fn close_level(levels: &mut Vec<(Option<String>, Vec<ImportNode>)>) {
    let Some((title, items)) = levels.pop() else {
        return;
    };
    let Some((_, parent)) = levels.last_mut() else {
        return;
    };
    match title {
        Some(title) => parent.push(ImportNode::folder(title, items)),
        None => parent.extend(items),
    }
}

fn write_html(nodes: &[Node], indent: usize, out: &mut String) {
    let pad = "    ".repeat(indent);
    for node in nodes {
        match node {
            Node::Bookmark { title, url, .. } => {
                out.push_str(&format!("{pad}<DT><A HREF=\"{}\">{}</A>\n", encode_entities(url), encode_entities(title)));
            }
            Node::Folder { title, children, .. } => {
                out.push_str(&format!("{pad}<DT><H3>{}</H3>\n{pad}<DL><p>\n", encode_entities(title)));
                write_html(children, indent + 1, out);
                out.push_str(&format!("{pad}</DL><p>\n"));
            }
        }
    }
}

/// Erzeugt eine Datei, die Chrome, Edge und Firefox importieren koennen.
pub fn export_html(nodes: &[Node]) -> String {
    let mut out = String::from(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Favoriten</TITLE>\n<H1>Favoriten</H1>\n<DL><p>\n",
    );
    write_html(nodes, 1, &mut out);
    out.push_str("</DL><p>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_mit_ordnern() {
        let html = "<DL><p>\n<DT><A HREF=\"https://a.example/?x=1&amp;y=2\">A &amp; B</A>\n<DT><H3 ADD_DATE=\"1\">Ordner</H3>\n<DL><p>\n<DT><A HREF=\"https://b.example/\">B</A>\n</DL><p>\n</DL>";
        let nodes = parse_import("bookmarks.html", html).unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].title, "A & B");
        assert_eq!(nodes[0].url.as_deref(), Some("https://a.example/?x=1&y=2"));
        assert_eq!(nodes[1].title, "Ordner");
        assert_eq!(nodes[1].children.len(), 1);
    }

    #[test]
    fn alte_json_formate() {
        let list = parse_import("bookmarks.json", r#"[{"name":"WUG","url":"https://wolframgruppe.de/"}]"#).unwrap();
        assert_eq!(list[0].title, "WUG");
        let dict = parse_import("x.json", r#"{"bookmarks":{"Y":"https://y.example"}}"#).unwrap();
        assert_eq!(dict[0].url.as_deref(), Some("https://y.example"));
        assert!(parse_import("x.json", "{\"a\":1}").is_err());
    }

    #[test]
    fn firefox_sicherung() {
        let json = r#"{"guid":"root________","title":"","typeCode":2,"type":"text/x-moz-place-container","children":[
            {"title":"toolbar","type":"text/x-moz-place-container","children":[
                {"title":"Heise","type":"text/x-moz-place","uri":"https://www.heise.de/"},
                {"type":"text/x-moz-place-separator"},
                {"title":"","type":"text/x-moz-place","uri":"https://ohne-titel.example/"}]},
            {"title":"mobile","type":"text/x-moz-place-container"},
            {"title":"leer","type":"text/x-moz-place-container","children":[]}]}"#;
        let nodes = parse_import("bookmarks-2026-12-23.json", json).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].title, "toolbar");
        assert_eq!(nodes[0].children.len(), 2);
        assert_eq!(nodes[0].children[0].url.as_deref(), Some("https://www.heise.de/"));
        assert_eq!(nodes[0].children[1].title, "https://ohne-titel.example/");
    }

    #[test]
    fn export_laesst_sich_wieder_einlesen() {
        let tree = vec![Node::Folder {
            id: "1".into(),
            title: "F <1>".into(),
            children: vec![Node::Bookmark { id: "2".into(), title: "T\"".into(), url: "https://t.example/?a=1&b=2".into() }],
        }];
        let nodes = parse_import("export.html", &export_html(&tree)).unwrap();
        assert_eq!(nodes[0].title, "F <1>");
        assert_eq!(nodes[0].children[0].url.as_deref(), Some("https://t.example/?a=1&b=2"));
    }
}
