//! Schutz vor vorgetaeuschten Adressen (Homograph-Angriffe).
//!
//! Angreifer registrieren Domains, die mit Zeichen fremder Schriften echte
//! Namen nachahmen: "amαzon.com" (griechisches Alpha) oder "аррӏе.com"
//! (komplett kyrillisch). Verdaechtige Namen zeigt der Browser als Punycode
//! (xn--…) und warnt sichtbar.



use unicode_general_category::{get_general_category, GeneralCategory as Category};
use unicode_script::{Script, UnicodeScript};

/// Kyrillische/griechische Buchstaben, die lateinischen zum Verwechseln gleichen.
const LATIN_LOOKALIKES: &str = "аысԁеԍһіюјӏорԗԛѕԝхуъьҽпгѵѡαοικνρτυχϲεηωγ";
/// Lateinische Sonderformen, die wie normale ASCII-Buchstaben aussehen.
const DECEPTIVE_LATIN: &str = "ɑɡıȷĸſǀǁǂǃɩʟɴʀʏᴀᴄᴅᴇᴊᴋᴍᴏᴘᴛᴜᴠᴡᴢꞁ";
/// Japanische Wiederholungs-/Dehnungszeichen sind legitime Modifikatoren.
const JAPANESE_MARKS: &str = "ー々ゝゞヽヾ";

/// Schriftkombinationen, die in echten Domainnamen ueblich sind (CJK-Sprachen).
const ALLOWED_SCRIPT_MIXES: [&[Script]; 3] = [
    &[Script::Latin, Script::Han, Script::Hiragana, Script::Katakana],
    &[Script::Latin, Script::Han, Script::Hangul],
    &[Script::Latin, Script::Han, Script::Bopomofo],
];

fn script_name(script: Script) -> &'static str {
    match script {
        Script::Latin => "Lateinisch",
        Script::Cyrillic => "Kyrillisch",
        Script::Greek => "Griechisch",
        Script::Armenian => "Armenisch",
        Script::Hebrew => "Hebräisch",
        Script::Arabic => "Arabisch",
        Script::Han => "Chinesisch/Kanji",
        Script::Hiragana => "Hiragana",
        Script::Katakana => "Katakana",
        Script::Hangul => "Koreanisch",
        Script::Cherokee => "Cherokee",
        Script::Georgian => "Georgisch",
        other => other.full_name(),
    }
}

/// Schrift eines Zeichens; None fuer schriftneutrale Zeichen (Ziffern,
/// Bindestrich, kombinierende Akzente, die zum Vorgaenger gehoeren).
fn char_script(ch: char) -> Option<Script> {
    if ch.is_ascii() {
        return ch.is_ascii_alphabetic().then_some(Script::Latin);
    }
    match ch.script() {
        Script::Common | Script::Inherited | Script::Unknown => None,
        script => Some(script),
    }
}

fn label_scripts(label: &str) -> Vec<Script> {
    let mut scripts: Vec<Script> = Vec::new();
    for script in label.chars().filter_map(char_script) {
        if !scripts.contains(&script) {
            scripts.push(script);
        }
    }
    scripts
}

fn is_letter_mark_or_number(category: Category) -> bool {
    use Category::*;
    matches!(
        category,
        UppercaseLetter
            | LowercaseLetter
            | TitlecaseLetter
            | ModifierLetter
            | OtherLetter
            | NonspacingMark
            | SpacingMark
            | EnclosingMark
            | DecimalNumber
            | LetterNumber
            | OtherNumber
    )
}

fn char_reason(ch: char) -> Option<String> {
    let code = u32::from(ch);
    if DECEPTIVE_LATIN.contains(ch) {
        return Some(format!(
            "enthält das Zeichen „{ch}“ (U+{code:04X}), das einem normalen Buchstaben gleicht"
        ));
    }
    let category = get_general_category(ch);
    if category == Category::ModifierLetter && !JAPANESE_MARKS.contains(ch) {
        return Some(format!("enthält das unübliche Zeichen „{ch}“ (U+{code:04X})"));
    }
    if !is_letter_mark_or_number(category) && ch != '-' {
        return Some("enthält Sonder- oder unsichtbare Steuerzeichen".to_string());
    }
    None
}

/// Grund, warum ein einzelnes Namens-Label taeuschen koennte.
fn label_reason(label: &str, tld_scripts: &[Script]) -> Option<String> {
    if let Some(reason) = label.chars().find_map(char_reason) {
        return Some(reason);
    }
    let scripts = label_scripts(label);
    let is_usual_mix = ALLOWED_SCRIPT_MIXES
        .iter()
        .any(|mix| scripts.iter().all(|script| mix.contains(script)));
    if scripts.len() > 1 && !is_usual_mix {
        let mut names: Vec<&str> = scripts.iter().map(|script| script_name(*script)).collect();
        names.sort_unstable();
        return Some(format!("mischt mehrere Schriften ({})", names.join(", ")));
    }

    // Ganz-Schrift-Faelschung: nur Kyrillisch/Griechisch, aber jeder Buchstabe
    // sieht lateinisch aus. Unter einer gleichschriftigen Endung (z. B. .рф)
    // ist das ein normaler Name und wird nicht beanstandet.
    let only_script = if scripts.len() == 1 { scripts.first().copied() } else { None };
    let single = only_script.filter(|script| matches!(script, Script::Cyrillic | Script::Greek))?;
    if tld_scripts.contains(&single) {
        return None;
    }
    let mut letters = label.chars().filter(|ch| ch.is_alphabetic()).peekable();
    if letters.peek().is_some() && letters.all(|ch| LATIN_LOOKALIKES.contains(ch)) {
        return Some(format!(
            "besteht nur aus Zeichen der Schrift {}, die lateinischen Buchstaben zum Verwechseln ähnlich sehen",
            script_name(single)
        ));
    }
    None
}

/// Prueft einen Hostnamen (Unicode-Form) auf Taeuschungsmerkmale. Reine
/// ASCII-Namen (auch xn--…) sind nie verdaechtig: Was als Punycode angezeigt
/// wird, kann nicht mehr taeuschen.
pub fn homograph_reason(host: &str) -> Option<String> {
    if host.is_ascii() {
        return None;
    }
    let lowered = host.to_lowercase();
    let labels: Vec<&str> = lowered
        .trim_end_matches('.')
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();
    let tld_scripts = label_scripts(labels.last()?);
    labels
        .iter()
        .filter(|label| !label.is_ascii())
        .find_map(|label| label_reason(label, &tld_scripts))
}

#[cfg(test)]
mod tests {
    use super::homograph_reason;

    #[test]
    fn unverdaechtige_namen() {
        for host in ["example.com", "xn--bcher-kva.de", "bücher.de", "яндекс.рф", "日本語.jp", "münchen.de"] {
            assert_eq!(homograph_reason(host), None, "{host}");
        }
    }

    #[test]
    fn gemischte_schriften() {
        let reason = homograph_reason("amαzon.com").expect("muss auffallen");
        assert!(reason.contains("mischt mehrere Schriften"), "{reason}");
    }

    #[test]
    fn ganz_schrift_faelschung() {
        let reason = homograph_reason("аррӏе.com").expect("muss auffallen");
        assert!(reason.contains("Kyrillisch"), "{reason}");
    }

    #[test]
    fn taeuschende_sonderzeichen() {
        assert!(homograph_reason("paypaı.com").is_some());
    }
}
