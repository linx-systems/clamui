use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[path = "src/historical_summary.rs"]
mod historical_summary;

#[derive(Default)]
struct Entry {
    context: String,
    id: String,
    plural: Option<String>,
    translations: BTreeMap<usize, String>,
    fuzzy: bool,
}

#[derive(Clone, Copy)]
enum Field {
    Context,
    Id,
    Plural,
    Translation(usize),
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let po_dir = manifest_dir.join("../../po");
    let linguas = po_dir.join("LINGUAS");
    let drafts = po_dir.join("DRAFT_LINGUAS");
    println!("cargo:rerun-if-changed={}", linguas.display());
    println!("cargo:rerun-if-changed={}", drafts.display());
    println!("cargo:rerun-if-changed=src/historical_summary.rs");

    let drafts = draft_codes(&fs::read_to_string(&drafts).unwrap_or_default());
    let codes: Vec<String> = catalog_codes(&fs::read_to_string(&linguas).expect("read po/LINGUAS"))
        .into_iter()
        .filter(|code| !drafts.contains(code))
        .collect();

    let mut generated = String::from("static HISTORICAL_SUMMARY_TEMPLATES: &[CatalogEntry] = &[\n");
    for (key, forms) in historical_summary::TEMPLATES {
        generated.push_str("    CatalogEntry { key: ");
        generated.push_str(&rust_string(key));
        generated.push_str(", forms: &[");
        for form in *forms {
            generated.push_str(&rust_string(form));
            generated.push(',');
        }
        generated.push_str("] },\n");
    }
    generated.push_str("];\n\nstatic CATALOGS: &[CatalogDefinition] = &[\n");
    for code in codes {
        let path = po_dir.join(format!("{code}.po"));
        println!("cargo:rerun-if-changed={}", path.display());
        let entries = parse_po(&path);
        let header = entries
            .iter()
            .find(|entry| entry.id.is_empty())
            .and_then(|entry| entry.translations.get(&0))
            .cloned()
            .unwrap_or_default();
        let plural_rule = header_value(&header, "Plural-Forms").unwrap_or_default();
        let plural_count = plural_count(&plural_rule);

        generated.push_str("    CatalogDefinition { code: ");
        generated.push_str(&rust_string(&code));
        generated.push_str(", name: ");
        generated.push_str(&rust_string(language_name(&code)));
        generated.push_str(", plural_rule: ");
        generated.push_str(&rust_string(&plural_rule));
        generated.push_str(", entries: &[\n");

        for entry in entries.into_iter().filter(|entry| !entry.id.is_empty()) {
            let key = match &entry.plural {
                Some(plural) => format!("{}\0{}", entry.id, plural),
                None => entry.id.clone(),
            };
            let forms = translation_forms(&entry, plural_count);
            generated.push_str("        CatalogEntry { key: ");
            generated.push_str(&rust_string(&context_key(&entry.context, &key)));
            generated.push_str(", forms: &[");
            for form in forms {
                generated.push_str(&rust_string(&form));
                generated.push(',');
            }
            generated.push_str("] },\n");
        }
        generated.push_str("    ] },\n");
    }
    generated.push_str("];\n");

    let output =
        PathBuf::from(env::var("OUT_DIR").expect("output directory")).join("i18n_catalogs.rs");
    fs::write(output, generated).expect("write generated i18n catalogs");
}

fn parse_po(path: &Path) -> Vec<Entry> {
    let input =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    parse_po_text(path, &input)
}

fn parse_po_text(path: &Path, input: &str) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut entry = Entry::default();
    let mut field = None;

    let flush = |entries: &mut Vec<Entry>, entry: &mut Entry, field: &mut Option<Field>| {
        if !entry.id.is_empty() || !entry.translations.is_empty() {
            entries.push(std::mem::take(entry));
        }
        *field = None;
    };

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush(&mut entries, &mut entry, &mut field);
            continue;
        }
        if let Some(flags) = line.strip_prefix("#,") {
            if flags.split(',').any(|flag| flag.trim() == "fuzzy") {
                entry.fuzzy = true;
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }

        if let Some(value) = directive_value(line, "msgctxt") {
            entry.context = value;
            field = Some(Field::Context);
        } else if let Some(value) = directive_value(line, "msgid_plural") {
            entry.plural = Some(value);
            field = Some(Field::Plural);
        } else if let Some(value) = directive_value(line, "msgid") {
            entry.id = value;
            field = Some(Field::Id);
        } else if let Some((index, value)) = plural_translation_value(line) {
            entry.translations.insert(index, value);
            field = Some(Field::Translation(index));
        } else if let Some(value) = directive_value(line, "msgstr") {
            entry.translations.insert(0, value);
            field = Some(Field::Translation(0));
        } else if line.starts_with('"') {
            let value = po_string(line);
            match field {
                Some(Field::Context) => entry.context.push_str(&value),
                Some(Field::Id) => entry.id.push_str(&value),
                Some(Field::Plural) => entry
                    .plural
                    .get_or_insert_with(String::new)
                    .push_str(&value),
                Some(Field::Translation(index)) => entry
                    .translations
                    .entry(index)
                    .or_default()
                    .push_str(&value),
                None => panic!(
                    "continuation without directive in {}: {line}",
                    path.display()
                ),
            }
        } else {
            panic!("unsupported PO line in {}: {line}", path.display());
        }
    }
    flush(&mut entries, &mut entry, &mut field);
    entries
}

fn directive_value(line: &str, directive: &str) -> Option<String> {
    let rest = line.strip_prefix(directive)?;
    if rest.chars().next().map(char::is_whitespace) != Some(true) {
        return None;
    }
    Some(po_string(rest.trim_start()))
}

fn plural_translation_value(line: &str) -> Option<(usize, String)> {
    let rest = line.strip_prefix("msgstr[")?;
    let (index, value) = rest.split_once("]")?;
    let index = index.parse().ok()?;
    Some((index, po_string(value.trim_start())))
}

fn po_string(input: &str) -> String {
    let quoted = input
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or_else(|| panic!("invalid PO string: {input}"));
    let mut output = String::new();
    let mut chars = quoted.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            output.push(character);
            continue;
        }
        match chars.next().expect("unterminated PO escape") {
            'n' => output.push('\n'),
            'r' => output.push('\r'),
            't' => output.push('\t'),
            '"' => output.push('"'),
            '\\' => output.push('\\'),
            first @ '0'..='7' => {
                let mut octal = String::from(first);
                for _ in 0..2 {
                    match chars.clone().next() {
                        Some(next @ '0'..='7') => {
                            chars.next();
                            octal.push(next);
                        }
                        _ => break,
                    }
                }
                let byte = u8::from_str_radix(&octal, 8).expect("valid octal escape");
                output.push(char::from(byte));
            }
            escaped => output.push(escaped),
        }
    }
    output
}

fn header_value(header: &str, name: &str) -> Option<String> {
    header.lines().find_map(|line| {
        let value = line.strip_prefix(name)?.strip_prefix(':')?.trim();
        Some(value.to_owned())
    })
}

fn plural_count(rule: &str) -> usize {
    rule.split(';')
        .find_map(|part| part.trim().strip_prefix("nplurals=")?.trim().parse().ok())
        .filter(|count: &usize| *count > 0)
        .unwrap_or(2)
}

fn translation_forms(entry: &Entry, plural_count: usize) -> Vec<String> {
    match &entry.plural {
        Some(plural) => (0..plural_count)
            .map(|index| {
                let fallback = if index == 0 { &entry.id } else { plural };
                if entry.fuzzy {
                    fallback.clone()
                } else {
                    entry
                        .translations
                        .get(&index)
                        .filter(|translation| !translation.is_empty())
                        .cloned()
                        .unwrap_or_else(|| fallback.clone())
                }
            })
            .collect(),
        None => vec![if entry.fuzzy {
            entry.id.clone()
        } else {
            entry
                .translations
                .get(&0)
                .filter(|translation| !translation.is_empty())
                .cloned()
                .unwrap_or_else(|| entry.id.clone())
        }],
    }
}

fn context_key(context: &str, key: &str) -> String {
    if context.is_empty() {
        key.to_owned()
    } else {
        format!("{context}\u{4}{key}")
    }
}

fn rust_string(value: &str) -> String {
    format!("{value:?}")
}

/// One language code per line, `#` starts a comment. Only ASCII whitespace is
/// trimmed and anything but a single code such as `de`, `pt_BR` or `sr@latin`
/// is rejected, the same format scripts/check-translations.sh and
/// debian/build-deb.sh accept: `e t` is never read as `et`.
fn manifest_codes<'a>(name: &'a str, manifest: &'a str) -> impl Iterator<Item = &'a str> + 'a {
    manifest
        .lines()
        .map(|line| {
            line.split('#')
                .next()
                .unwrap_or_default()
                .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r'))
        })
        .filter(|code| !code.is_empty())
        .inspect(move |code| {
            if !is_language_code(code) {
                panic!("{name}: not a language code: {code:?}");
            }
        })
}

/// `ll`, `ll_RR` or `ll_RR@variant`: two or three ASCII letters, then optional
/// ASCII alphanumeric region and variant parts.
fn is_language_code(code: &str) -> bool {
    let part =
        |value: &str| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_alphanumeric());
    let (base, variant) = match code.split_once('@') {
        Some((base, variant)) => (base, Some(variant)),
        None => (code, None),
    };
    let (language, region) = match base.split_once('_') {
        Some((language, region)) => (language, Some(region)),
        None => (base, None),
    };
    (2..=3).contains(&language.len())
        && language.bytes().all(|byte| byte.is_ascii_alphabetic())
        && region.is_none_or(part)
        && variant.is_none_or(part)
}

/// English is the source language: `po/en.po` always ships, while `po/LINGUAS`
/// lists only translations, as Weblate's LINGUAS add-on maintains it.
fn catalog_codes(linguas: &str) -> Vec<String> {
    let mut codes = vec![SOURCE_LANGUAGE.to_owned()];
    for code in manifest_codes("po/LINGUAS", linguas) {
        if code == SOURCE_LANGUAGE {
            panic!("po/LINGUAS must not list the source language {SOURCE_LANGUAGE}");
        }
        if codes.iter().any(|known| known == code) {
            panic!("po/LINGUAS lists {code} more than once");
        }
        codes.push(code.to_owned());
    }
    codes.sort();
    codes
}

/// Languages Weblate already tracks in `po/LINGUAS` that do not ship until
/// their catalog is complete.
fn draft_codes(drafts: &str) -> Vec<String> {
    manifest_codes("po/DRAFT_LINGUAS", drafts)
        .map(|code| {
            if code == SOURCE_LANGUAGE {
                panic!("po/DRAFT_LINGUAS must not list the source language {SOURCE_LANGUAGE}");
            }
            code.to_owned()
        })
        .collect()
}

const SOURCE_LANGUAGE: &str = "en";

fn language_name(code: &str) -> &'static str {
    match code {
        "de" => "Deutsch",
        "en" => "English",
        "es" => "Español",
        "et" => "Eesti",
        "fr" => "Français",
        "hu" => "Magyar",
        "it" => "Italiano",
        "ja" => "日本語",
        "nb" => "Norsk bokmål",
        "pt_BR" => "Português (Brasil)",
        "sv" => "Svenska",
        "tr" => "Türkçe",
        "vi" => "Tiếng Việt",
        "zh_CN" => "简体中文",
        _ => panic!("unsupported catalog language in po/LINGUAS: {code}"),
    }
}
