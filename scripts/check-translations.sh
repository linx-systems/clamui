#!/bin/bash
# Validate gettext catalogs before merge.
#
# Checks:
#   1. POT and catalog syntax plus gettext format-string consistency.
#   2. Every active catalog has exact compiled coverage, complete plural forms,
#      and preserved named brace placeholders. Plural entries are checked in
#      the PO source too, because msgfmt drops some half-translated ones.
#   3. po/en.po (source language) exists and LINGUAS names exactly the other
#      catalogs, as Weblate's LINGUAS add-on maintains it.
#   4. Draft catalogs (po/DRAFT_LINGUAS) do not ship yet: they only need valid
#      syntax and preserved placeholders in the entries already translated.
#   5. Generated MO files are not committed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

LINGUAS="po/LINGUAS"
DRAFT_LINGUAS="po/DRAFT_LINGUAS"
POT="po/clamui.pot"
SOURCE_LANGUAGE="en"
# Translations that must stay shipped. New languages may be added on top once
# build.rs knows their display name.
REQUIRED_TRANSLATIONS=(de es fr hu it nb pt_BR vi zh_CN)
mapfile -t SUPPORTED_CODES < <(
    sed -n '/^fn language_name/,/^}/p' crates/clamui-core/build.rs \
        | sed -n 's/^ *"\([A-Za-z_]*\)" => .*/\1/p'
)
ERRORS=0
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Prints the language code on one LINGUAS or DRAFT_LINGUAS line, or nothing
# for a blank or comment line. On anything that is not a single code such as
# "de", "pt_BR" or "sr@latin" (for example "e t", also with a no-break space)
# it prints the trimmed line and fails. build.rs and debian/build-deb.sh accept
# the same format, so all three read a manifest the same way.
manifest_code() {
    local LC_ALL=C
    local line="${1%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    printf '%s' "$line"
    [ -z "$line" ] || [[ "$line" =~ ^[A-Za-z]{2,3}(_[A-Za-z0-9]+)?(@[A-Za-z0-9]+)?$ ]]
}

mapfile -t PO_FILES < <(find po/ -maxdepth 1 -type f -name "*.po" -printf '%f\n' | sort)
LINGUAS_CODES=()
if [ -f "$LINGUAS" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        if ! line="$(manifest_code "$line")"; then
            echo "::error file=$LINGUAS::Not a language code: '$line'"
            ERRORS=$((ERRORS + 1))
            continue
        fi
        [ -n "$line" ] && LINGUAS_CODES+=("$line")
    done < "$LINGUAS"
    mapfile -t LINGUAS_CODES < <(printf '%s\n' "${LINGUAS_CODES[@]}" | grep -v '^$' | sort)
else
    echo "::error file=$LINGUAS::Missing active locale manifest"
    ERRORS=$((ERRORS + 1))
fi

DRAFT_CODES=()
if [ -f "$DRAFT_LINGUAS" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        if ! line="$(manifest_code "$line")"; then
            echo "::error file=$DRAFT_LINGUAS::Not a language code: '$line'"
            ERRORS=$((ERRORS + 1))
            continue
        fi
        [ -n "$line" ] && DRAFT_CODES+=("$line")
    done < "$DRAFT_LINGUAS"
fi

echo "Translation validation"
echo "  Active PO files found: ${#PO_FILES[@]}"
echo "  Active LINGUAS entries: ${#LINGUAS_CODES[@]}"
echo "  Draft languages: ${#DRAFT_CODES[@]}"
echo

mapfile -t MO_FILES < <(find po/ -name "*.mo" -print | sort)
if [ "${#MO_FILES[@]}" -gt 0 ]; then
    for mo in "${MO_FILES[@]}"; do
        echo "::error file=$mo::Compiled .mo file should not be committed: $mo"
        ERRORS=$((ERRORS + 1))
    done
fi

if [ ! -f "$POT" ]; then
    echo "::error file=$POT::Missing canonical gettext template"
    ERRORS=$((ERRORS + 1))
elif ! msgfmt -c --check-format -o /dev/null "$POT"; then
    echo "::error file=$POT::msgfmt validation failed for the gettext template"
    ERRORS=$((ERRORS + 1))
fi

echo "Checking active locale manifest..."
if [ ! -f "po/${SOURCE_LANGUAGE}.po" ]; then
    echo "::error file=po/${SOURCE_LANGUAGE}.po::Missing source-language catalog"
    ERRORS=$((ERRORS + 1))
fi
if [[ " ${LINGUAS_CODES[*]} " == *" $SOURCE_LANGUAGE "* ]]; then
    echo "::error file=$LINGUAS::Source language '$SOURCE_LANGUAGE' must not be listed in LINGUAS"
    ERRORS=$((ERRORS + 1))
fi
mapfile -t DUPLICATE_CODES < <(printf '%s\n' "${LINGUAS_CODES[@]}" | uniq -d)
for language in "${DUPLICATE_CODES[@]}"; do
    [ -n "$language" ] || continue
    echo "::error file=$LINGUAS::Language '$language' is listed more than once"
    ERRORS=$((ERRORS + 1))
done
for language in "${REQUIRED_TRANSLATIONS[@]}"; do
    if [[ " ${LINGUAS_CODES[*]} " != *" $language "* ]]; then
        echo "::error file=$LINGUAS::Missing supported locale '$language'"
        ERRORS=$((ERRORS + 1))
    fi
done
for language in "${LINGUAS_CODES[@]}"; do
    if [ "$language" != "$SOURCE_LANGUAGE" ] && [[ " ${SUPPORTED_CODES[*]} " != *" $language "* ]]; then
        echo "::error file=$LINGUAS::Language '$language' needs a display name in crates/clamui-core/build.rs and a date format in crates/clamui-core/src/i18n.rs"
        ERRORS=$((ERRORS + 1))
    fi
done

for language in "${DRAFT_CODES[@]}"; do
    if [[ " ${LINGUAS_CODES[*]} " != *" $language "* ]]; then
        echo "::error file=$DRAFT_LINGUAS::Draft language '$language' is not listed in LINGUAS"
        ERRORS=$((ERRORS + 1))
    fi
    if [[ " ${REQUIRED_TRANSLATIONS[*]} " == *" $language "* ]]; then
        echo "::error file=$DRAFT_LINGUAS::Shipped language '$language' cannot be a draft"
        ERRORS=$((ERRORS + 1))
    fi
done

for po in "${PO_FILES[@]}"; do
    language="${po%.po}"
    [ "$language" = "$SOURCE_LANGUAGE" ] && continue
    if [[ " ${LINGUAS_CODES[*]} " != *" $language "* ]]; then
        echo "::error file=$LINGUAS::Active catalog '$po' is not listed in LINGUAS"
        ERRORS=$((ERRORS + 1))
    fi
done

for language in "${LINGUAS_CODES[@]}"; do
    if [ ! -f "po/${language}.po" ]; then
        echo "::error file=$LINGUAS::Language '$language' is listed in LINGUAS but po/${language}.po does not exist"
        ERRORS=$((ERRORS + 1))
    fi
done

if ! command -v bun >/dev/null 2>&1; then
    echo "::error::Bun is required to validate compiled active catalogs"
    ERRORS=$((ERRORS + 1))
    BUN_AVAILABLE=false
else
    BUN_AVAILABLE=true
fi

echo "Validating active catalogs..."
# msgfmt drops a plural entry whose first form is empty, so a half-translated
# plural would never reach the compiled-catalog check below.
if [ "$BUN_AVAILABLE" = true ] && [ "${#PO_FILES[@]}" -gt 0 ] \
    && ! bun "$SCRIPT_DIR/check-po-plurals.ts" "${PO_FILES[@]/#/po/}"; then
    echo "::error::Translated plural entries must fill every form"
    ERRORS=$((ERRORS + 1))
fi
COMPILED_CATALOGS=()
for po in "${PO_FILES[@]}"; do
    language="${po%.po}"
    po_path="po/$po"
    compiled_catalog="$TMP_DIR/$language.mo"
    if ! msgfmt -c --check-format --statistics --output-file="$compiled_catalog" "$po_path" 2>&1; then
        echo "::error file=$po_path::msgfmt validation failed for active catalog"
        ERRORS=$((ERRORS + 1))
        continue
    fi

    msgcmp_options=()
    if [[ " ${DRAFT_CODES[*]} " == *" $language "* ]]; then
        # Untranslated and fuzzy entries in a draft still count as present.
        # Compiling ignores fuzzy entries, so they never ship.
        msgcmp_options=(--use-untranslated --use-fuzzy)
    fi
    if [ -f "$POT" ] && ! msgcmp "${msgcmp_options[@]}" "$po_path" "$POT" >/dev/null; then
        echo "::error file=$po_path::Active catalog is incompatible with $POT"
        ERRORS=$((ERRORS + 1))
    fi

    if [[ " ${DRAFT_CODES[*]} " == *" $language "* ]]; then
        COMPILED_CATALOGS+=("draft:$language=$compiled_catalog")
    else
        COMPILED_CATALOGS+=("$language=$compiled_catalog")
    fi
done

if [ -f "$POT" ] && [ "${#COMPILED_CATALOGS[@]}" -eq "${#PO_FILES[@]}" ]; then
    template_po="$TMP_DIR/template.po"
    template_mo="$TMP_DIR/template.mo"
    if ! msgen --output-file="$template_po" "$POT"; then
        echo "::error file=$POT::Unable to generate the source-identity catalog"
        ERRORS=$((ERRORS + 1))
    elif ! msgfmt -c --check-format --output-file="$template_mo" "$template_po"; then
        echo "::error file=$POT::Unable to compile the source-identity catalog"
        ERRORS=$((ERRORS + 1))
    elif [ "$BUN_AVAILABLE" = true ] && ! bun "$SCRIPT_DIR/check-compiled-catalogs.ts" "$template_mo" "${COMPILED_CATALOGS[@]}"; then
        echo "::error file=$POT::Compiled active catalog validation failed"
        ERRORS=$((ERRORS + 1))
    fi
fi


if [ "$ERRORS" -gt 0 ]; then
    echo "Found $ERRORS translation error(s)."
    exit 1
fi

echo "All translation checks passed."
