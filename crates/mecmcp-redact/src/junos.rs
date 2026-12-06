//! Junos profile (MEC-1245): pieces of redaction coverage rustjunosmcp's
//! `collect_jtac_support_bundle` (`redact=true`, the default) needs that this
//! crate's vendor-agnostic `crate::xml`/`crate::text` passes do not provide
//! on their own.
//!
//! - [`redact_xml`] — the generic XML pass (denylisted element/attribute
//!   names plus the [`crate::shape`] value-shape catch-all) already covers
//!   most of rustjunosmcp's locked `REDACT_ELEMENT_NAMES` list. What is left
//!   over is a handful of element names (e.g. a bare `<value>` element, as in
//!   the NTP `authentication-key` secret,
//!   `<key><name>1</name><type>md5</type><value>$9$...</value></key>`) that
//!   are deliberately not on [`crate::denylist`] — as a substring or exact
//!   match they are far too generic to redact unconditionally across every
//!   vendor this crate serves — but within Junos's own closed NETCONF element
//!   vocabulary, treating them as unconditionally secret-bearing is the same
//!   judgement call rustjunosmcp already made and has shipped on for years.
//!   `is_extra_secret_element` derives this set from
//!   [`redact_log_text`]'s own `REDACT_LOG_KEYS` vocabulary rather than
//!   hand-maintaining a second list, so the XML and text passes cannot drift
//!   apart on which Junos-specific names are secret-bearing. [`redact_xml`]
//!   is the generic pass plus that derived set, not a second XML scanner
//!   (parser differentials are exactly the risk a second hand-rolled XML walk
//!   would invite).
//! - [`redact_log_text`] — a conservative, `set`-statement-aware line
//!   redactor for the non-XML support-bundle artefacts (`/var/log/*` files,
//!   `request support information` tech-support output). This is *not* a
//!   thin wrapper over `crate::text::redact`: that pass is substring-keyed
//!   and intentionally over-redacts (documented, accepted cost for the
//!   generic multi-vendor case) — it matches `secret` inside `secretary` and
//!   flags a bare prose mention of a denylisted word with no config-syntax
//!   signal at all. A support bundle's `/var/log/*` files are full of prose
//!   (syslog messages, command echoes), so that cost is not acceptable here.
//!   This pass instead whole-word-matches a closed, Junos-specific key list
//!   and only redacts the following value when a config-syntax signal is
//!   present: quotes, a `=`, a trailing `;`/`{`, a Junos crypt hash, or a
//!   preceding `set` statement (including one echoed mid-line in a
//!   `UI_CMDLINE_READ_LINE` syslog entry).
//!
//! Ported from `rust-junosmcp-srx-core/src/workflows/support_bundle/redact.rs`
//! (Phase 3 design doc § "Redact rules"; `docs/superpowers/plans/`
//! `2026-07-13-audit-field-redaction.md`), which becomes a thin call-through
//! to this module.

#![deny(clippy::indexing_slicing, clippy::string_slice)]

use crate::RedactError;
use crate::denylist::is_denylisted_key;
use crate::junos_session::scan_preserving_sessions;
use crate::policy::{RedactionPolicy, active};
use crate::shape::{is_crypt_hash, is_enc_marker, looks_like_secret_value};
use crate::xml;

/// Junos element names whose value is always a secret, independent of its
/// `crate::denylist`-covered ancestor and of whether the text itself looks
/// like a crypt hash — see the module docs for why a name like `value` needs
/// to be named here at all (`key` is already denylisted under exact match).
///
/// Derived from [`REDACT_LOG_KEYS`] — the text pass's own closed vocabulary —
/// rather than kept as a second hand-maintained list: any entry already
/// covered by [`crate::denylist::is_denylisted_key`] is skipped (it is
/// already secret-bearing everywhere, not just in Junos XML), and anything
/// left over is exactly the set of Junos-specific element names the generic
/// XML pass would otherwise miss. Adding a name to `REDACT_LOG_KEYS` gives it
/// XML coverage for free; the two lists cannot drift apart.
fn is_extra_secret_element(local_name: &str) -> bool {
    REDACT_LOG_KEYS.contains(&local_name) && !is_denylisted_key(local_name)
}

/// JSON-key counterpart of [`is_extra_secret_element`]: only hyphenated
/// (multi-word) entries. Bare words such as `value`/`key`/`community` are
/// ordinary JSON field names (batch `commands[].value`, `{"value": orig}`
/// exempt wrappers) and would destroy non-secret output; the XML path keeps
/// them because there they are element names, not response-envelope fields.
fn is_extra_secret_json_key(key: &str) -> bool {
    key.contains('-') && is_extra_secret_element(key)
}

/// Junos configuration keywords that contain `session` but are not secrets
/// (`then log session-init`, `limit-session`, ...). Exact local-name match
/// against a closed vocabulary; the shared denylist's `session` substring
/// entry would otherwise redact the element's own text and its whole
/// subtree. The waiver is value-aware (see `xml::any_ancestor_secret`): it
/// only applies to empty or numeric values, and every descendant element and
/// every non-numeric value is still judged on its own.
fn is_session_keyword_element(local_name: &str) -> bool {
    matches!(
        local_name,
        "session-init" | "session-close" | "limit-session"
    )
}

/// String-leaf / text-node scan shared by [`redact_json_value`] and
/// [`redact_xml`]: generic scan with the session shield, then
/// [`redact_log_text`] (the composition [`redact_text`] uses).
fn scan_junos_text(text: &str) -> String {
    scan_preserving_sessions(text, |chunk| redact_log_text(&crate::text::redact(chunk)))
}

/// String-value scan for [`redact_json_value`]. A value that is an XML
/// document, such as a captured `| display xml` reply, gets the structural
/// [`redact_xml`], because a whole-string text scan reads markup as values
/// and truncates it. Any other value, including `<`-led text that does not
/// parse, gets [`scan_junos_text`].
fn scan_junos_json_string(text: &str) -> String {
    if text.trim_start().starts_with('<')
        && let Ok(redacted) = redact_xml(text)
    {
        return redacted;
    }
    scan_junos_text(text)
}

/// Redact a Junos NETCONF/XML support-bundle artefact.
///
/// Like [`crate::redact_xml_str`], with four Junos additions: the
/// Junos-specific extra element set is always treated as secret-bearing, as
/// element and as attribute names (see the module docs); the closed
/// `session` keyword elements are waived when their value is benign;
/// character data, processing instructions and DOCTYPE declarations are
/// scanned like [`redact_text`] (generic scan with the session shield, then
/// [`redact_log_text`]) instead of the generic scan alone; and attribute
/// values not otherwise masked and comment bodies get that same scan, where
/// the generic pass runs shape checks only. Adjacent text, references
/// and CDATA are scanned as one string and written back as one text node; a
/// lone CDATA section keeps its CDATA form. A processing instruction whose
/// text the character-data scan would change is dropped; a DOCTYPE always
/// loses its internal subset and is dropped when the scan would change the
/// rest.
///
/// # Errors
/// Returns [`RedactError::InvalidXml`] when `input` does not parse as
/// well-formed XML — callers on a fail-closed path (anything shipped in a
/// JTAC support bundle) must refuse the artefact rather than fall back to
/// the unredacted input.
pub fn redact_xml(input: &str) -> Result<String, RedactError> {
    if matches!(active(), RedactionPolicy::DisabledByOperator { .. }) {
        xml::validate(input)?;
        return Ok(input.to_string());
    }
    xml::redact_with(
        input,
        &is_extra_secret_element,
        &|w| {
            (is_session_keyword_element(w.ancestor) && xml::is_benign_value(w.value))
                || crate::junos_session::bfd_xml_waives(w)
        },
        &scan_junos_text,
    )
}

/// Redact a JSON value in place with the Junos-specific key vocabulary.
///
/// Object keys go through the generic denylist plus the hyphenated Junos
/// extra keys (`privacy-key`; bare words such as `value` are ordinary field
/// names and are not secret), with the session waiver: the closed `session`
/// vocabulary of [`redact_xml`] is kept when its value is benign (null, bool,
/// number, empty or digits-only string); every other value, nested secret and
/// real `session*` key is still redacted. String values go through the
/// generic text scan with the session shield (so vetted `session` counters
/// and keywords survive), then [`redact_log_text`], the same composition as
/// [`redact_text`]. A string value that parses as XML (it starts with `<`)
/// gets [`redact_xml`] instead, so it stays well-formed.
pub fn redact_json_value(value: &mut serde_json::Value) {
    if matches!(active(), RedactionPolicy::DisabledByOperator { .. }) {
        return;
    }
    crate::json::redact_with_waiver(
        value,
        &is_session_keyword_element,
        &is_extra_secret_json_key,
        &scan_junos_json_string,
    );
}

/// Redact unstructured Junos CLI/config text: the generic
/// [`crate::redact_text`] denylist, then [`redact_log_text`]'s Junos
/// vocabulary, with non-secret `session` text preserved (counter rows such
/// as `Valid sessions: 12`, the `session-init`/`session-close`/`limit-session`
/// keywords, and `show security flow session ...` filters with an address or
/// integer argument). Preservation only removes the `session`-substring
/// trigger from vetted keyword and counter text: a keyword is shielded only
/// when the rest of its line holds only vetted keywords and filter arguments, and everything the generic and Junos
/// passes mask on their own is still masked. Passes input through unchanged
/// when [`active`] is [`RedactionPolicy::DisabledByOperator`].
#[must_use]
pub fn redact_text(input: &str) -> String {
    if matches!(active(), RedactionPolicy::DisabledByOperator { .. }) {
        return input.to_string();
    }
    scan_preserving_sessions(input, |text| redact_log_text(&crate::redact_text(text)))
}

/// Redact a Junos non-XML support-bundle artefact (`/var/log/*` files,
/// `request support information` tech-support text). Always succeeds — there
/// is no parse step to fail on free-form text.
#[must_use]
pub fn redact_log_text(input: &str) -> String {
    if matches!(active(), RedactionPolicy::DisabledByOperator { .. }) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    // `split_inclusive` keeps the line terminator attached, preserving the
    // exact newline structure (including any final newline) on rejoin.
    for line in input.split_inclusive('\n') {
        out.push_str(&redact_log_line(line));
    }
    out
}

/// True when `input` is shaped like XML: trimmed of leading whitespace, it
/// starts with `<` followed by an XML name-start character (ASCII letter,
/// `_`, or `:`), a `?` (`<?xml ...?>` declaration), or a `!` (`<!--`
/// comment, `<!DOCTYPE`). This is a shape test only, not a parse — it exists
/// so the dispatcher in [`redact_log_artefact`] can pick the XML-vs-text path
/// from what the input *looks like* rather than from whether parsing happens
/// to succeed (see that function's doc comment for why the distinction
/// matters). A `<` followed by a digit (a syslog PRI prefix, e.g. `<134>`)
/// or by punctuation deliberately does not count: those are text artefacts
/// that merely contain an angle bracket, not XML.
fn looks_like_xml_shaped(input: &str) -> bool {
    let mut chars = input.trim_start().chars();
    chars.next() == Some('<')
        && matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || matches!(c, '_' | ':' | '?' | '!'))
}

/// Route a captured support-bundle artefact through the appropriate pass.
///
/// The choice of path is made from the artefact's *shape*
/// (`looks_like_xml_shaped`), decided before any parsing is attempted —
/// never from whether parsing happens to succeed. Picking the path by parse
/// outcome is a parser differential: two artefacts of the same kind could
/// take different redaction paths depending on incidental byte content
/// elsewhere in the file, and an artefact's secret coverage must not be
/// allowed to depend on that.
///
/// XML-shaped input returns [`redact_xml`]'s structural result as is. That
/// pass already runs the generic scan and [`redact_log_text`] over every
/// character-data run (adjacent text, references and CDATA joined),
/// whatever element holds it (e.g. directly under `<rpc-reply>` when the
/// expected wrapper element is absent), masks attributes named by the
/// generic denylist or the Junos extra element set, runs the same scan over
/// the remaining attribute values and comment bodies, drops processing instructions and
/// DOCTYPE declarations that the character-data scan would change, and
/// strips every DOCTYPE's internal subset (see [`redact_xml`]). The XML
/// declaration is not scanned. A second line-oriented pass over
/// the serialized document would read markup as values: `privacy-key
/// [REDACTED]</output>` is a bare token to that pass, and masking it
/// truncates the document.
///
/// Non-XML-shaped input never goes through the XML pass (so it is never
/// XML-escaped or whitespace-normalised — see [`redact_xml`]'s doc comment).
/// It instead gets `crate::text::redact`'s denylisted-key/PEM-block/shape
/// scan as a floor under [`redact_log_text`]: that generic pass is
/// substring-keyed and case-insensitive where this module's own closed,
/// whole-word `REDACT_LOG_KEYS` scan is not, and it also handles a `key:
/// value` / JSON `"key": "value"` shape and PEM blocks that
/// [`redact_log_text`] alone does not recognise. Running both passes
/// over-redacts prose relative to [`redact_log_text`] alone — an accepted
/// cost the generic pass already takes everywhere else it is the floor —
/// but an artefact leaving the user's infrastructure for JTAC must not leak
/// a secret shape that pass would have caught.
///
/// # Errors
/// Fail-closed: when `input` is XML-shaped but [`redact_xml`] cannot parse
/// it, this returns [`RedactError::InvalidXml`] instead of falling back to
/// the line-oriented pass alone — that pass knows nothing about element
/// structure, so it is not a safe stand-in for a structural redactor that
/// failed. Callers on a fail-closed path must leave the artefact out of the
/// bundle and record that it did.
pub fn redact_log_artefact(input: &str) -> Result<String, RedactError> {
    if looks_like_xml_shaped(input) {
        redact_xml(input)
    } else {
        Ok(redact_log_text(&crate::text::redact(input)))
    }
}

/// Element/key names whose value in Junos CLI/log syntax is a secret. Whole-
/// word matched (see [`is_word_char`]) against a closed, Junos-specific
/// vocabulary — unlike [`crate::denylist::is_denylisted_key`]'s deliberate
/// substring matching, which would turn `secret` into a false-positive match
/// inside `secretary`.
pub(crate) const REDACT_LOG_KEYS: &[&str] = &[
    "pre-shared-key",
    "secret",
    "simple-password",
    "encrypted-password",
    "community",
    "hmac-key",
    "authentication-key",
    "authentication-password",
    "privacy-password",
    "privacy-key",
    "password",
    "chap-secret",
    "default-chap-secret",
    "local-password",
    "hello-authentication-key",
    "plain-text-password-value",
    "key",
    "value",
];

/// Characters that form part of a Junos identifier token. Used for whole-word
/// matching of key names (so `community` does not match inside
/// `community-name` and `secret` does not match inside `secretary`).
#[allow(clippy::indexing_slicing)] // called with bounds-checked byte offsets
fn is_word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Byte offset of the end of the identifier word starting at `start` (a run
/// of [`is_word_char`] bytes). Returns `start` when there is no word there.
fn word_end(line: &str, start: usize) -> usize {
    let bytes = line.as_bytes();
    let mut end = start;
    // SOUND: all byte indexing is bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    while end < bytes.len() && is_word_char(bytes[end]) {
        end += 1;
    }
    end
}

/// Fallback for a compound key not on the closed [`REDACT_LOG_KEYS`] list: a
/// Junos field whose last hyphen-separated segment is `password`, `secret`,
/// or `key` (e.g. a future `foo-bar-secret`), or one that ends in the
/// `-password-value` shape, is treated as sensitive. Kept narrower than
/// substring matching (which would catch `password` inside `passwordless`)
/// by anchoring on the final segment, and only consulted in `set` context
/// (see the caller) so it does not add new prose false positives.
fn matches_sensitive_key_suffix(word: &str) -> bool {
    word.ends_with("-password-value")
        || matches!(
            word.rsplit('-').next().unwrap_or(word),
            "password" | "secret" | "key"
        )
}

/// Redact a single log line (which may include a trailing `\n`).
fn redact_log_line(line: &str) -> String {
    // `set:` is the Junos audit marker (`UI_CFG_AUDIT_SET`); when present the
    // whole line is config context. Otherwise set-context is decided per-key
    // by `SetScan`, which also catches a `set` statement echoed mid-line
    // (e.g. a `UI_CMDLINE_READ_LINE` syslog entry).
    let audit_context = line.contains("set:");
    let mut set_scan = SetScan::new(line);
    let mut floor = FloorScan::default();

    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut idx = 0;
    while idx < bytes.len() {
        // SOUND: `idx > 0` guard ensures `idx - 1` is valid.
        #[allow(clippy::indexing_slicing)]
        let at_boundary = idx == 0 || !is_word_char(bytes[idx - 1]);
        let mut matched = false;
        if at_boundary {
            for key in REDACT_LOG_KEYS {
                let klen = key.len();
                let end = idx + klen;
                // SOUND: `idx` is always a char boundary, `klen` is the byte
                // length of an ASCII key, so `end` is also a char boundary.
                // The `end <= bytes.len()` guard prevents out-of-bounds.
                #[allow(clippy::indexing_slicing)]
                if end <= bytes.len()
                    && &bytes[idx..end] == key.as_bytes()
                    && (end == bytes.len() || !is_word_char(bytes[end]))
                {
                    let set_context = audit_context || set_scan.precedes(idx);
                    if let Some((value_start, value_end)) = redactable_value(line, end, set_context)
                    {
                        // SOUND: `idx` is a char boundary, `value_start` comes
                        // from `value_token`, which guarantees char
                        // boundaries (scans for ASCII delimiters or
                        // `line.len()`).
                        #[allow(clippy::string_slice)]
                        out.push_str(&line[idx..value_start]);
                        out.push_str("[REDACTED]");
                        idx = value_end;
                        matched = true;
                    }
                    break;
                }
            }
            if !matched {
                let end = word_end(line, idx);
                let set_context = audit_context || set_scan.precedes(idx);
                // SOUND: `idx`/`end` are char boundaries (`word_end` scans
                // ASCII `is_word_char` bytes only).
                #[allow(clippy::string_slice)]
                if end > idx
                    && set_context
                    && matches_sensitive_key_suffix(&line[idx..end])
                    && let Some((value_start, value_end)) = redactable_value(line, end, set_context)
                {
                    #[allow(clippy::string_slice)]
                    out.push_str(&line[idx..value_start]);
                    out.push_str("[REDACTED]");
                    idx = value_end;
                    matched = true;
                }
            }
        }
        // Crypt-hash floor: whatever key (if any) precedes it, a token that
        // looks like a reversible Junos secret (`$9$...` etc. — see
        // `crate::shape::looks_like_secret_value`) never occurs in prose, so
        // it is safe to redact unconditionally at any token boundary. This
        // catches values sitting after a key not on `REDACT_LOG_KEYS` and
        // bare hash tokens with no preceding key at all. The boundary is
        // "previous byte is not ASCII alphanumeric" rather than a fixed
        // delimiter set, so structured forms (`k=v`, `k:v`, `(v)`, `,v,`,
        // `[v]`, or a non-ASCII byte such as U+00A0) still find the start of
        // the token — a hash value never has an alphanumeric glued directly
        // in front of it.
        if !matched {
            // SOUND: `idx > 0` guard ensures `idx - 1` is valid.
            #[allow(clippy::indexing_slicing)]
            let at_token_boundary = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            if at_token_boundary && let Some(value_end) = floor.secret_end(line, idx) {
                out.push_str("[REDACTED]");
                idx = value_end;
                matched = true;
            }
        }
        if !matched {
            // Push the current char (respecting UTF-8 boundaries).
            // SOUND: `idx` is always a char boundary (loop invariant).
            #[allow(clippy::string_slice)]
            let ch = line[idx..]
                .chars()
                .next()
                .expect("chars().next() cannot fail: loop invariant idx < line.len()");
            out.push(ch);
            idx += ch.len_utf8();
        }
    }
    out
}

/// English determiners/possessives that, when sitting between a `set` token
/// and a sensitive key, indicate prose ("we set the secret aside") rather
/// than a Junos `set` config statement. Used to suppress false positives.
const SET_CONTEXT_STOPWORDS: &[&str] = &[
    "the", "a", "an", "this", "that", "these", "those", "my", "your", "our", "his", "her", "its",
    "their",
];

/// Whether `byte` may appear in a Junos config path element: alphanumerics
/// plus `-_/.:`. Tokens with spaces, quotes, or other punctuation are not
/// config identifiers.
fn is_config_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'/' | b'.' | b':')
}

/// Whether a whole-word `set` (same word-boundary rule as [`is_word_char`])
/// ends at byte offset `at`.
fn whole_word_set_ends_at(bytes: &[u8], at: usize) -> bool {
    at.checked_sub(3).and_then(|start| bytes.get(start..at)) == Some(b"set".as_slice())
        && at
            .checked_sub(4)
            .and_then(|before| bytes.get(before))
            .is_none_or(|&byte| !is_word_char(byte))
        && bytes.get(at).is_none_or(|&byte| !is_word_char(byte))
}

/// Decides whether a Junos `set` config statement precedes a key on this
/// line: true when a whole-word `set` (see [`whole_word_set_ends_at`] — this
/// also matches a `set` with a quote or other punctuation glued directly
/// against it, as when a shell or syslog line quotes or structurally encodes
/// the echoed command) appears earlier on the line and every
/// whitespace-separated token between the rightmost such `set` and the key is
/// a config identifier (not a stopword) once its own leading/trailing quote
/// characters are stripped. This catches both a line that starts with
/// `set ...` and a `set ...` statement echoed mid-line (e.g. a
/// `UI_CMDLINE_READ_LINE` syslog: `... load-configuration set snmp community
/// VALUE ...`), while leaving prose like "we set the secret aside" untouched
/// because the intervening "the" is a stopword.
///
/// Keys are queried at increasing offsets, so the line is scanned once,
/// forward, keeping only the state of the tail since the rightmost `set`:
/// a line with many keys or a long whitespace run stays linear (mecmcp#584).
struct SetScan<'a> {
    line: &'a str,
    /// Bytes before this offset have been scanned.
    pos: usize,
    /// A whole-word `set` ends before `pos`.
    seen_set: bool,
    /// A finished token after the rightmost `set` is not a config identifier.
    tail_bad: bool,
    /// The token in progress at `pos`.
    token: TailToken,
}

/// A tail token so far, against the `['"]* identifier ['"]*` shape that
/// stripping quotes and requiring a non-empty config identifier accepts.
#[derive(Clone, Copy)]
enum TailToken {
    /// No token in progress: start of the tail, or just after whitespace.
    None,
    /// Only quotes so far.
    Quotes,
    /// Identifier bytes from this offset onward.
    Ident(usize),
    /// Identifier `[start, end)` followed by quotes.
    Closed(usize, usize),
    /// Cannot be a config identifier.
    Bad,
}

impl<'a> SetScan<'a> {
    fn new(line: &'a str) -> Self {
        Self {
            line,
            pos: 0,
            seen_set: false,
            tail_bad: false,
            token: TailToken::None,
        }
    }

    /// Whether a `set` statement precedes the key at `key_start`: a word
    /// boundary, at or after every earlier query's.
    fn precedes(&mut self, key_start: usize) -> bool {
        let line = self.line;
        let bytes = line.as_bytes();
        // A `set` ending exactly at `key_start` would need a word byte there.
        debug_assert!(
            bytes
                .get(key_start.wrapping_sub(1))
                .is_none_or(|&byte| !is_word_char(byte))
        );
        let base = self.pos;
        // An out-of-order query fails safe: set context only redacts more.
        let Some(segment) = line.get(base..key_start) else {
            return true;
        };
        for (offset, ch) in segment.char_indices() {
            let at = base + offset;
            if whole_word_set_ends_at(bytes, at) {
                self.seen_set = true;
                self.tail_bad = false;
                self.token = TailToken::None;
            }
            self.token = if ch.is_whitespace() {
                self.tail_bad |= !self.token_ok(at);
                TailToken::None
            } else if ch == '\'' || ch == '"' {
                match self.token {
                    TailToken::None | TailToken::Quotes => TailToken::Quotes,
                    TailToken::Ident(start) => TailToken::Closed(start, at),
                    other => other,
                }
            } else if u8::try_from(ch).is_ok_and(is_config_identifier_byte) {
                match self.token {
                    TailToken::None | TailToken::Quotes => TailToken::Ident(at),
                    TailToken::Ident(start) => TailToken::Ident(start),
                    TailToken::Closed(..) | TailToken::Bad => TailToken::Bad,
                }
            } else {
                TailToken::Bad
            };
        }
        self.pos = key_start;
        self.seen_set && !self.tail_bad && self.token_ok(key_start)
    }

    /// Whether the token in progress, cut at `end`, is a config identifier
    /// that is not a stopword (vacuously true with no token in progress).
    fn token_ok(&self, end: usize) -> bool {
        let (start, stop) = match self.token {
            TailToken::None => return true,
            TailToken::Quotes | TailToken::Bad => return false,
            TailToken::Ident(start) => (start, end),
            TailToken::Closed(start, stop) => (start, stop),
        };
        // SOUND: identifier bytes are ASCII, so both ends are char boundaries.
        #[allow(clippy::string_slice)]
        let ident = &self.line[start..stop];
        !SET_CONTEXT_STOPWORDS.contains(&ident)
    }
}

/// Format qualifiers that may sit between a sensitive key and its value in
/// Junos config/log syntax (e.g. `pre-shared-key ascii-text "$9$..."`). When
/// present they are preserved and the *following* token is redacted.
const VALUE_QUALIFIERS: &[&str] = &["ascii-text", "hexadecimal", "plain-text", "encrypted"];

/// XML entity form of a double quote (`&quot;`). CLI text a caller hands to
/// [`redact_log_text`] straight out of serialized XML may still have its
/// literal `"` characters XML-escaped; [`value_token`] and
/// [`redactable_value`] must recognise this form too, or a quoted value with
/// an internal space is only partially matched up to the first space —
/// leaking the remainder.
const QUOT_ENTITY: &[u8] = b"&quot;";

/// True when `bytes[pos..]` starts with `needle`, without slicing (this
/// module denies `clippy::indexing_slicing`/`clippy::string_slice`).
fn bytes_start_with(bytes: &[u8], pos: usize, needle: &[u8]) -> bool {
    needle
        .iter()
        .enumerate()
        .all(|(i, &b)| bytes.get(pos + i) == Some(&b))
}

/// Given the byte offset just past a matched key, decide whether the
/// following value should be redacted and return its `[start, end)` byte
/// range (the slice to replace with the marker, excluding any trailing `;`).
/// Returns `None` when there is no config signal, leaving prose mentions
/// untouched.
fn redactable_value(line: &str, after_key: usize, set_context: bool) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    let pos = after_key;

    // Equals form: optional spaces, `=`, optional spaces, then the value.
    // SOUND: all byte indexing is bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    let mut scan = pos;
    #[allow(clippy::indexing_slicing)]
    while scan < bytes.len() && (bytes[scan] == b' ' || bytes[scan] == b'\t') {
        scan += 1;
    }
    #[allow(clippy::indexing_slicing)]
    if scan < bytes.len() && bytes[scan] == b'=' {
        scan += 1;
        #[allow(clippy::indexing_slicing)]
        while scan < bytes.len() && (bytes[scan] == b' ' || bytes[scan] == b'\t') {
            scan += 1;
        }
        return value_token(line, scan);
    }

    // Space form: require at least one space after the key.
    // SOUND: bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    if pos >= bytes.len() || (bytes[pos] != b' ' && bytes[pos] != b'\t') {
        return None;
    }
    let mut pos = pos;
    #[allow(clippy::indexing_slicing)]
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    if pos >= bytes.len() {
        return None;
    }

    // Optional format qualifier (e.g. `ascii-text`): preserved, value
    // follows.
    let mut qualifier_present = false;
    let (tok_start, tok_end) = token_bounds(line, pos);
    // SOUND: `token_bounds` guarantees char boundaries (scans for ASCII
    // delimiters or line.len()).
    #[allow(clippy::string_slice)]
    if VALUE_QUALIFIERS.contains(&&line[tok_start..tok_end]) {
        qualifier_present = true;
        pos = tok_end;
        // SOUND: bounds-checked against bytes.len().
        #[allow(clippy::indexing_slicing)]
        while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            return None;
        }
    }

    let (value_start, value_end) = value_token(line, pos)?;
    // SOUND: bounds checks prevent out-of-bounds indexing.
    #[allow(clippy::indexing_slicing)]
    let quoted = bytes[value_start] == b'"'
        || bytes[value_start] == b'\''
        || bytes_start_with(bytes, value_start, QUOT_ENTITY);
    #[allow(clippy::indexing_slicing)]
    let terminated = value_end < bytes.len() && bytes[value_end] == b';';
    // A `{` (optionally preceded by whitespace) opens a config block — treat
    // it as a terminator like `;` (legacy curly-brace SNMP syntax, e.g.
    // `community NAME {`).
    let mut block_scan = value_end;
    // SOUND: bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    while block_scan < bytes.len() && (bytes[block_scan] == b' ' || bytes[block_scan] == b'\t') {
        block_scan += 1;
    }
    // SOUND: bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    let opens_block = block_scan < bytes.len() && bytes[block_scan] == b'{';
    // SOUND: `value_token` guarantees char boundaries (scans for ASCII
    // delimiters or line.len()).
    #[allow(clippy::string_slice)]
    let hash = looks_like_secret_value(&line[value_start..value_end]);

    if quoted || qualifier_present || terminated || opens_block || hash || set_context {
        Some((value_start, value_end))
    } else {
        None
    }
}

/// Locate the value token starting at `pos`, returning its `[start, end)`
/// byte range. A quoted token — delimited by `"`, `'`, or the XML entity
/// `&quot;` — spans to its matching closing quote; a bare token runs until
/// whitespace or a `;` terminator. Returns `None` at end-of-line.
fn value_token(line: &str, pos: usize) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    if pos >= bytes.len() {
        return None;
    }
    // SOUND: bounds-checked above.
    #[allow(clippy::indexing_slicing)]
    let first = bytes[pos];
    if first == b'"' || first == b'\'' {
        let mut end = pos + 1;
        // Stop at `\n`: an unterminated quote must not consume the line
        // terminator and merge with the next line. Skip `\"`/`\'` (escaped
        // quote) rather than treating it as the closing delimiter, so a
        // value containing an escaped quote is not truncated mid-value.
        // SOUND: bounds-checked against bytes.len().
        #[allow(clippy::indexing_slicing)]
        while end < bytes.len() && bytes[end] != first && bytes[end] != b'\n' {
            if bytes[end] == b'\\' && end + 1 < bytes.len() && bytes[end + 1] == first {
                end += 2;
            } else {
                end += 1;
            }
        }
        // SOUND: bounds-checked.
        #[allow(clippy::indexing_slicing)]
        if end < bytes.len() && bytes[end] == first {
            end += 1; // include the closing quote
        }
        // `end` is always a char boundary: either `bytes.len()`, a `\n`, or
        // one byte past an ASCII quote (`"` or `'`), all of which are char
        // boundaries.
        return Some((pos, end));
    }
    if bytes_start_with(bytes, pos, QUOT_ENTITY) {
        let mut end = pos + QUOT_ENTITY.len();
        while end < bytes.len() && !bytes_start_with(bytes, end, QUOT_ENTITY) {
            end += 1;
        }
        if end < bytes.len() {
            end += QUOT_ENTITY.len(); // include the closing entity
        }
        // `end` only ever lands where the ASCII byte sequence `&quot;`
        // starts or matches `bytes.len()`, both of which are char
        // boundaries — the scan advances one byte at a time but a partial
        // match can never stop mid-multi-byte-char, since `&` (0x26) never
        // occurs as a UTF-8 continuation byte (0x80-0xBF).
        return Some((pos, end));
    }
    let (start, end) = token_bounds(line, pos);
    if start == end {
        None
    } else {
        Some((start, end))
    }
}

/// Whether `byte` delimits a token for the crypt-hash floor scan: whitespace,
/// the angle brackets a captured artefact's embedded XML-ish text can carry,
/// and the punctuation that wraps a value in structured log forms (`k=v;`,
/// `(v)`, `,v,`, `[v]`, `{v}`) (see [`redact_log_line`]'s floor pass).
fn is_token_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b';'
            | b'<'
            | b'>'
            | b'"'
            | b'\''
            | b','
            | b')'
            | b']'
            | b'}'
    )
}

/// Like [`value_token`], but a bare (unquoted) token also stops at `<`/`>` —
/// the floor pass runs over artefacts that may embed XML-ish text, where a
/// hash token can sit directly against a tag delimiter with no whitespace.
fn floor_value_token(line: &str, pos: usize) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    if pos >= bytes.len() {
        return None;
    }
    // SOUND: bounds-checked above.
    #[allow(clippy::indexing_slicing)]
    let first = bytes[pos];
    if first == b'"' || first == b'\'' || bytes_start_with(bytes, pos, QUOT_ENTITY) {
        return value_token(line, pos);
    }
    let mut end = pos;
    // SOUND: all byte indexing is bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    while end < bytes.len() && !is_token_delimiter(bytes[end]) {
        end += 1;
    }
    if end == pos { None } else { Some((pos, end)) }
}

/// Strip the surrounding quote (or `&quot;` entity) delimiters from a
/// `[start, end)` span returned by [`value_token`]/[`floor_value_token`], so
/// [`looks_like_secret_value`] (which anchors on the value's own leading
/// byte, e.g. a crypt hash's `$`) sees the value and not its delimiters.
fn token_inner_for_shape_check(line: &str, start: usize, end: usize) -> &str {
    let bytes = line.as_bytes();
    // SOUND: `start`/`end` come from `value_token`/`floor_value_token`, which
    // guarantee char boundaries.
    #[allow(clippy::string_slice, clippy::indexing_slicing)]
    if end > start && (bytes[start] == b'"' || bytes[start] == b'\'') {
        let close = bytes[start];
        if end - start >= 2 && bytes[end - 1] == close {
            &line[start + 1..end - 1]
        } else {
            &line[start + 1..end]
        }
    } else if bytes_start_with(bytes, start, QUOT_ENTITY) {
        let qlen = QUOT_ENTITY.len();
        if end >= start + 2 * qlen && bytes_start_with(bytes, end - qlen, QUOT_ENTITY) {
            &line[start + qlen..end - qlen]
        } else {
            &line[start + qlen..end]
        }
    } else {
        &line[start..end]
    }
}

/// Per-line memo for [`redact_log_line`]'s crypt-hash floor pass. The pass
/// keeps every token it checks unless it is a secret (which is replaced and
/// skipped), so a later token start inside a kept token of the same kind
/// ends where that token does — a bare token runs to the same delimiter, and
/// a quote inside a quoted token was skipped as escaped, so a walk from it
/// rejoins the earlier walk — and its inner value is a suffix of a value
/// [`looks_like_secret_value`] already rejected. A long token with many
/// internal boundaries (`a.a.a…`, `x=x=…`, `\"\"\"…`) is therefore walked
/// and fully shape-checked once, not once per boundary (mecmcp#584).
/// `&quot;` tokens need no memo: each walk stops at the next entity start,
/// so walks overlap by at most the 6-byte entity and total walk length is
/// still O(n).
#[derive(Default)]
struct FloorScan {
    /// `pos` of the previous call, pinning the non-decreasing order.
    last_pos: usize,
    /// End of the last bare token checked.
    bare_end: usize,
    /// End of the last `"`-quoted token checked.
    double_quoted_end: usize,
    /// End of the last `'`-quoted token checked.
    single_quoted_end: usize,
    /// `[ws_start, ws_end)` is whitespace and `ws_end` is not (or is the line end).
    ws_start: usize,
    ws_end: usize,
}

impl FloorScan {
    /// End of the [`floor_value_token`] at `pos` when its inner value (see
    /// [`token_inner_for_shape_check`]) is non-empty and looks like a secret
    /// value; `None` otherwise. `pos` must not precede an earlier call's.
    fn secret_end(&mut self, line: &str, pos: usize) -> Option<usize> {
        debug_assert!(pos >= self.last_pos, "floor queries must not go backwards");
        self.last_pos = pos;
        let bytes = line.as_bytes();
        let (memo, quote_len) = match *bytes.get(pos)? {
            b'"' => (Some(&mut self.double_quoted_end), 1),
            b'\'' => (Some(&mut self.single_quoted_end), 1),
            _ if bytes_start_with(bytes, pos, QUOT_ENTITY) => (None, 0),
            _ => (Some(&mut self.bare_end), 0),
        };
        let (end, suffix) = match memo {
            Some(end) if pos + 1 < *end => (*end, true),
            memo => {
                let (_, end) = floor_value_token(line, pos)?;
                if let Some(slot) = memo {
                    *slot = end;
                }
                (end, false)
            }
        };
        let inner = token_inner_for_shape_check(line, pos, end);
        if inner.is_empty() {
            return None;
        }
        let secret = if suffix {
            // The suffix cannot hold the `-AQ==` or PEM marker the whole
            // value lacked; only the shapes anchored at its start remain.
            let inner_start = pos + quote_len;
            let inner_end = inner_start + inner.len();
            let value_start = self.trim_start_offset(line, inner_start).min(inner_end);
            // SOUND: `value_start` is `inner_end` or where `trim_start`
            // landed, both char boundaries.
            #[allow(clippy::string_slice)]
            let trimmed = &line[value_start..inner_end];
            is_crypt_hash(inner) || is_enc_marker(trimmed)
        } else {
            looks_like_secret_value(inner)
        };
        secret.then_some(end)
    }

    /// The offset `trim_start` lands on from `start` (the line end when only
    /// whitespace follows), memoised so a whitespace run is walked once.
    fn trim_start_offset(&mut self, line: &str, start: usize) -> usize {
        if !(self.ws_start..self.ws_end).contains(&start) {
            // SOUND: `start` is a token start or one past an ASCII quote, so
            // a char boundary.
            #[allow(clippy::string_slice)]
            let rest = &line[start..];
            self.ws_start = start;
            self.ws_end = line.len() - rest.trim_start().len();
        }
        self.ws_end
    }
}

/// Bare-token bounds starting at `pos`: a run until whitespace, `;`, or EOL.
fn token_bounds(line: &str, pos: usize) -> (usize, usize) {
    let bytes = line.as_bytes();
    let mut end = pos;
    // SOUND: all byte indexing is bounds-checked against bytes.len().
    #[allow(clippy::indexing_slicing)]
    while end < bytes.len()
        && bytes[end] != b' '
        && bytes[end] != b'\t'
        && bytes[end] != b'\n'
        && bytes[end] != b'\r'
        && bytes[end] != b';'
    {
        end += 1;
    }
    // `end` is always a char boundary: either `bytes.len()` or pointing to an
    // ASCII delimiter (space, tab, newline, carriage return, or semicolon).
    (pos, end)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "readability in tests")]
mod tests {
    use super::*;

    #[test]
    fn bare_value_element_is_redacted_even_without_a_denylisted_ancestor() {
        let xml = "<root><value>leak-value</value></root>";
        let got = redact_xml(xml).unwrap();
        assert!(!got.contains("leak-value"), "got: {got}");
    }

    #[test]
    fn xml_pass_covers_every_text_pass_key_not_already_in_the_shared_denylist() {
        for key in REDACT_LOG_KEYS {
            if is_denylisted_key(key) {
                // Already covered by the shared denylist regardless of
                // vendor; only the Junos-specific leftovers are this
                // module's job to cover.
                continue;
            }
            let xml = format!("<rpc-reply><{key}>FAKEleak{key}</{key}></rpc-reply>");
            let got = redact_xml(&xml).unwrap();
            let leak = format!("FAKEleak{key}");
            assert!(!got.contains(&leak), "key {key:?} leaked: {got}");
        }
    }

    #[test]
    fn unrelated_elements_are_untouched() {
        let xml = "<host><name>r1.example.net</name></host>";
        let got = redact_xml(xml).unwrap();
        assert_eq!(got, xml);
    }

    #[test]
    fn malformed_xml_is_refused_not_shipped_unredacted() {
        assert!(redact_xml("<unclosed><secret>oops").is_err());
    }

    #[test]
    fn prose_mention_of_a_denylisted_word_is_untouched() {
        let line = "Note: the secret to success is consistent testing.";
        assert_eq!(redact_log_text(line), line);
    }

    #[test]
    fn substring_of_a_denylisted_word_is_untouched() {
        let line = "The secretary updated the community-board listing today";
        assert_eq!(redact_log_text(line), line);
    }

    #[test]
    fn qualified_quoted_pre_shared_key_is_redacted() {
        let line = r#"set security ike policy p pre-shared-key ascii-text "$9$abcDEF123""#; // gitleaks:allow -- fabricated Junos $9$ PSK fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("$9$abcDEF123"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ PSK fixture, not a real key
        assert!(got.contains("pre-shared-key"), "got: {got}");
        assert!(got.contains("ascii-text"), "got: {got}");
    }

    #[test]
    fn bare_value_on_set_statement_is_redacted() {
        let got = redact_log_text("set snmp community privateRO");
        assert!(!got.contains("privateRO"), "got: {got}");
    }

    #[test]
    fn semicolon_terminated_community_is_redacted() {
        let got = redact_log_text("    community s3cr3tCommunity;");
        assert!(!got.contains("s3cr3tCommunity"), "got: {got}");
        assert!(got.trim_end().ends_with(';'), "got: {got}");
    }

    #[test]
    fn bare_junos_hash_is_redacted() {
        let got = redact_log_text("encrypted-password $6$saltsalt$hashhashhash");
        assert!(!got.contains("$6$saltsalt$hashhashhash"), "got: {got}");
    }

    #[test]
    fn hmac_key_equals_form_is_redacted() {
        let got = redact_log_text("hmac-key=deadbeefcafe1234");
        assert!(!got.contains("deadbeefcafe1234"), "got: {got}");
        assert!(got.contains("hmac-key="), "got: {got}");
    }

    #[test]
    fn newline_structure_is_preserved_across_lines() {
        let input = "ts=1 user=admin action=login\nset security ike policy p pre-shared-key ascii-text \"$9$leakme\"\nts=2 user=admin action=logout\n"; // gitleaks:allow -- fabricated Junos $9$ PSK fixture, not a real key
        let got = redact_log_text(input);
        assert!(!got.contains("$9$leakme"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ PSK fixture, not a real key
        assert!(got.contains("action=login"), "got: {got}");
        assert!(got.contains("action=logout"), "got: {got}");
        assert_eq!(got.lines().count(), 3, "got: {got}");
    }

    #[test]
    fn tech_support_output_text_is_redacted() {
        let tech_support = "Hostname: srx1\nset security ike policy p1 pre-shared-key ascii-text \"$9$leakedPSK\";\nset snmp community privateRO;\n"; // gitleaks:allow -- fabricated Junos $9$ PSK fixture, not a real key
        let got = redact_log_text(tech_support);
        assert!(!got.contains("leakedPSK"), "got: {got}");
        assert!(!got.contains("privateRO"), "got: {got}");
    }

    #[test]
    fn midline_set_statement_in_a_cmdline_echo_is_redacted() {
        let line = "Jun  5 12:00:00 host mgd[123]: UI_CMDLINE_READ_LINE: User 'admin', \
                    command 'load-configuration rpc rpc ... set snmp community SMOKE89LEAK \
                    authorization read-only'";
        let got = redact_log_text(line);
        assert!(!got.contains("SMOKE89LEAK"), "got: {got}");
    }

    #[test]
    fn curly_brace_config_block_value_is_redacted() {
        let got = redact_log_text("    community s3cr3tCommunity {\n");
        assert!(!got.contains("s3cr3tCommunity"), "got: {got}");
        assert!(got.trim_end().ends_with('{'), "got: {got}");
    }

    #[test]
    fn cli_text_embedded_in_xml_without_an_output_wrapper_is_scrubbed() {
        let xml = "<rpc-reply>set snmp community leakedXML;\n</rpc-reply>";
        let got = redact_log_artefact(xml).unwrap();
        assert!(!got.contains("leakedXML"), "got: {got}");
    }

    #[test]
    fn non_xml_text_still_goes_through_the_log_text_floor() {
        let text = "Hostname: srx1\nset snmp community leakedBad;\n";
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("leakedBad"), "got: {got}");
    }

    // ── whether a non-XML-shaped artefact gets the full redaction floor
    // must not depend on incidental byte content elsewhere in the file;
    // these cases exercise secret shapes that this module's own closed,
    // whole-word key list does not cover on its own. ────────────────────

    #[test]
    fn colon_form_password_with_a_stray_ampersand_elsewhere_is_redacted() {
        let text = "httpd: login password: FAKEcolonPass && ok";
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("FAKEcolonPass"), "got: {got}");
    }

    #[test]
    fn json_form_password_with_a_stray_ampersand_elsewhere_is_redacted() {
        let text = r#"jweb: a & b {"password":"FAKEjsonPass"}"#;
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("FAKEjsonPass"), "got: {got}");
    }

    #[test]
    fn uppercase_set_statement_with_a_stray_ampersand_elsewhere_is_redacted() {
        let text = "a & b\nSET SNMP COMMUNITY FAKEUpperCase";
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("FAKEUpperCase"), "got: {got}");
    }

    #[test]
    fn unqualified_bare_pre_shared_key_with_a_stray_ampersand_elsewhere_is_redacted() {
        let text = "a & b\npre-shared-key FAKEUnqualifiedPsk";
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("FAKEUnqualifiedPsk"), "got: {got}");
    }

    #[test]
    fn pem_private_key_block_with_a_stray_ampersand_elsewhere_is_redacted() {
        let text = "a & b\n-----BEGIN RSA PRIVATE KEY-----\nFAKEbase64PemBody\n-----END RSA PRIVATE KEY-----\n"; // gitleaks:allow -- fabricated PEM fixture, not a real key
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("FAKEbase64PemBody"), "got: {got}");
    }

    // ── non-XML-shaped text must not be routed through the XML pass at
    // all, since that pass XML-escapes and normalises the output —
    // corrupting a support-bundle log file that happens to parse as
    // all-text XML. ───────────────────────────────────────────────────

    #[test]
    fn non_xml_shaped_text_is_not_xml_escaped_even_when_it_would_parse_as_xml() {
        let text = r#"user said "hi" it's fine"#;
        let got = redact_log_artefact(text).unwrap();
        assert_eq!(got, text, "got: {got}");
    }

    // ── a raw syslog line with a PRI prefix (`<NNN>`) is not XML-shaped
    // and must not be refused by the fail-closed XML path. ─────────────

    #[test]
    fn syslog_pri_prefixed_line_is_not_refused() {
        let text = "<134>Oct 2 mgd: set snmp community FAKEsyslogPri";
        let got = redact_log_artefact(text).unwrap();
        assert!(!got.contains("FAKEsyslogPri"), "got: {got}");
    }

    // ── crypt-hash floor in `redact_log_text`: a `$9$...`-shaped value is
    // redacted whatever key precedes it, or with no preceding key at all. ──

    #[test]
    fn hash_after_a_key_not_on_the_closed_list_is_redacted() {
        let line = r#"set snmp v3 usm local-engine user u1 privacy-aes128 privacy-key "$9$FAKEaes128priv""#; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("$9$FAKEaes128priv"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_after_a_compound_key_hyphen_joined_to_an_unlisted_word_is_redacted() {
        let line = r#"set protocols isis interface ge-0/0/0.0 level 2 hello-authentication-key "$9$FAKEisisHello""#; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("$9$FAKEisisHello"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_after_firewall_user_password_is_redacted() {
        let line = r#"set access profile p1 client c1 firewall-user password "$9$FAKEfwUserPw""#; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("$9$FAKEfwUserPw"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_after_ppp_chap_and_pap_secret_keys_is_redacted() {
        let chap = r#"set interfaces ge-0/0/0 unit 0 ppp-options chap default-chap-secret "$9$FAKEchapSecret""#; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got_chap = redact_log_text(chap);
        assert!(!got_chap.contains("$9$FAKEchapSecret"), "got: {got_chap}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key

        let pap =
            r#"set interfaces ge-0/0/1 unit 0 ppp-options pap local-password "$9$FAKEpapSecret""#; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got_pap = redact_log_text(pap);
        assert!(!got_pap.contains("$9$FAKEpapSecret"), "got: {got_pap}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn bare_hash_token_with_no_preceding_key_is_redacted() {
        let line = "unexpected diagnostic dump: $9$FAKEbareToken follows no known key"; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("$9$FAKEbareToken"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    // ── when `redact_xml` cannot parse XML-shaped input, the caller refuses
    // the artefact instead of falling back to a weaker pass. ───────────────

    #[test]
    fn truncated_xml_missing_closing_tags_is_refused() {
        let bad = "<configuration><snmp><community><name>FAKEcommunity</name>"; // gitleaks:allow -- fabricated fixture, not a real community string
        assert!(redact_log_artefact(bad).is_err());
    }

    #[test]
    fn truncated_xml_around_an_encrypted_password_is_refused() {
        let bad = "<system><root-authentication><encrypted-password>$6$FAKEsalt$FAKEhash</encrypted-password>"; // gitleaks:allow -- fabricated Junos $6$ fixture, not a real hash
        assert!(redact_log_artefact(bad).is_err());
    }

    #[test]
    fn truncated_xml_around_a_pre_shared_key_is_refused() {
        let bad = "<pre-shared-key><ascii-text>FAKEplainpsk</ascii-text>"; // gitleaks:allow -- fabricated fixture, not a real key
        assert!(redact_log_artefact(bad).is_err());
    }

    #[test]
    fn well_formed_xml_with_an_unresolvable_entity_is_refused() {
        let bad = "<configuration>&nbsp;<snmp><community><name>FAKEcommunity</name></community></snmp></configuration>"; // gitleaks:allow -- fabricated fixture, not a real community string
        assert!(redact_log_artefact(bad).is_err());
    }

    #[test]
    fn a_bare_unescaped_angle_bracket_in_text_is_refused() {
        let bad = "<community><name>FAKEcommunity</name></community> < more text"; // gitleaks:allow -- fabricated fixture, not a real community string
        assert!(redact_log_artefact(bad).is_err());
    }

    // ── a quoted value with an escaped quote is redacted in full, and an
    // unterminated quote does not consume the line terminator. ─────────────

    #[test]
    fn quoted_value_with_an_escaped_quote_is_fully_redacted() {
        let line = r#"set security ike policy p pre-shared-key ascii-text "ab\"FAKEtail""#; // gitleaks:allow -- fabricated fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEtail"), "got: {got}");
        assert!(!got.contains("ab\\\""), "got: {got}");
    }

    #[test]
    fn unterminated_quote_does_not_merge_with_the_next_line() {
        let input = "set security ike policy p pre-shared-key ascii-text \"FAKEunterminated\nnext line user=admin action=login\n";
        let got = redact_log_text(input);
        assert_eq!(got.lines().count(), 2, "got: {got}");
        assert!(got.contains("action=login"), "got: {got}");
    }

    // ── the crypt-hash floor fires at a structured (non-whitespace)
    // delimiter, not only at whitespace/quote/angle-bracket boundaries. ────

    #[test]
    fn hash_after_equals_sign_with_no_space_is_redacted() {
        let got = redact_log_text("foo=$9$FAKEequalsForm"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        assert!(!got.contains("$9$FAKEequalsForm"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_after_colon_with_no_space_is_redacted() {
        let got = redact_log_text("key:$9$FAKEcolonForm"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        assert!(!got.contains("$9$FAKEcolonForm"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_inside_parentheses_is_redacted() {
        let got = redact_log_text("rollback diff (hash:$9$FAKEparenForm)"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        assert!(!got.contains("$9$FAKEparenForm"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_between_commas_in_a_csv_line_is_redacted() {
        let got = redact_log_text("field1,$9$FAKEcsvForm,field3"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        assert!(!got.contains("$9$FAKEcsvForm"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_inside_square_brackets_is_redacted() {
        let got = redact_log_text("tags=[$9$FAKEbracketForm]"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        assert!(!got.contains("$9$FAKEbracketForm"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    #[test]
    fn hash_preceded_by_a_non_breaking_space_is_redacted() {
        let line = "diagnostic:\u{a0}$9$FAKEnbspForm"; // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("$9$FAKEnbspForm"), "got: {got}"); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
    }

    // ── compound keys not on the closed `REDACT_LOG_KEYS` list are still
    // redacted in `set` context when their final segment is sensitive. ─────

    #[test]
    fn plain_text_password_value_key_is_redacted() {
        let got = redact_log_text(
            "set system root-authentication plain-text-password-value FAKEplaintextRoot",
        );
        assert!(!got.contains("FAKEplaintextRoot"), "got: {got}");
    }

    #[test]
    fn unlisted_compound_key_ending_in_secret_is_redacted_in_set_context() {
        let got = redact_log_text("set system services oauth client-app-secret FAKEoauthSecret");
        assert!(!got.contains("FAKEoauthSecret"), "got: {got}");
    }

    #[test]
    fn unlisted_compound_key_ending_in_password_value_is_redacted_in_set_context() {
        let got = redact_log_text("set system login user u1 vault-password-value FAKEvaultValue");
        assert!(!got.contains("FAKEvaultValue"), "got: {got}");
    }

    #[test]
    fn prose_mention_of_a_compound_secret_looking_word_without_set_context_is_untouched() {
        let line = "Note: the database-password field was rotated by the admin team today";
        assert_eq!(redact_log_text(line), line);
    }

    // ── a `set` statement echoed with a quote glued to the token still
    // establishes set context. ───────────────────────────────────────────

    #[test]
    fn quoted_set_token_in_a_cmdline_echo_establishes_set_context_for_a_closed_list_key() {
        let line = "UI_CMDLINE_READ_LINE: User 'u', command 'set snmp community FAKEcomm authorization read-only'";
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEcomm"), "got: {got}");
    }

    #[test]
    fn quoted_set_token_in_a_cmdline_echo_establishes_set_context_for_a_hyphenated_key() {
        let line = "… command 'set protocols bgp group g authentication-key FAKEbgp'"; // gitleaks:allow -- fabricated fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEbgp"), "got: {got}");
    }

    #[test]
    fn quoted_set_token_in_a_cmdline_echo_establishes_set_context_for_a_compound_suffix_key() {
        let line = "… command 'set system root-authentication plain-text-password-value FAKEa'";
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEa"), "got: {got}");
    }

    #[test]
    fn quoted_set_token_in_a_cmdline_echo_establishes_set_context_for_privacy_key() {
        let line =
            "… command 'set snmp v3 usm local-engine user u1 privacy-aes128 privacy-key FAKEc'"; // gitleaks:allow -- fabricated fixture, not a real key
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEc"), "got: {got}");
    }

    #[test]
    fn quoted_set_token_in_a_cmdline_echo_establishes_set_context_for_an_unlisted_compound_key() {
        let line = "… command 'set system foo-auth-password FAKEb'";
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEb"), "got: {got}");
    }

    #[test]
    fn set_token_with_a_quote_glued_directly_to_it_in_a_structured_audit_line_establishes_set_context()
     {
        let line = r#"audit: cmd="set snmp community FAKEstructured""#;
        let got = redact_log_text(line);
        assert!(!got.contains("FAKEstructured"), "got: {got}");
    }

    #[test]
    fn session_keyword_elements_pass_through_without_truncating_the_document() {
        let xml = "<configuration><security><screen><ids-option><name>s1</name>\
<limit-session><source-ip-based>100</source-ip-based>\
<destination-ip-based>200</destination-ip-based></limit-session></ids-option></screen>\
<policies><policy><name>p</name><then><log><session-init/><session-close/></log>\
<permit/></then></policy></policies></security></configuration>";
        let got = redact_xml(xml).unwrap();
        assert_eq!(got, xml);
    }

    #[test]
    fn session_keyword_element_with_pretty_printed_whitespace_is_kept() {
        let xml = "<limit-session>\n  <source-ip-based>100</source-ip-based>\n</limit-session>";
        assert_eq!(redact_xml(xml).unwrap(), xml);
    }

    #[test]
    fn non_numeric_text_under_a_session_keyword_element_is_still_redacted() {
        let got = redact_xml("<session-init>FAKEtoken123</session-init>").unwrap();
        assert!(!got.contains("FAKEtoken123"), "got: {got}");
        let got = redact_xml("<limit-session>FAKEtoken123</limit-session>").unwrap();
        assert!(!got.contains("FAKEtoken123"), "got: {got}");
    }

    #[test]
    fn secrets_nested_in_a_session_keyword_element_are_still_redacted() {
        let got = redact_xml(
            "<limit-session><password>FAKEpw</password><secret>FAKEs</secret></limit-session>",
        )
        .unwrap();
        assert!(
            !got.contains("FAKEpw") && !got.contains("FAKEs"),
            "got: {got}"
        );
    }

    #[test]
    fn real_session_elements_are_still_redacted() {
        for xml in [
            "<session>FAKEsess1</session>",
            "<session-id>FAKEsess1</session-id>",
            "<session-token>FAKEsess1</session-token>",
            "<session-key>FAKEsess1</session-key>",
            "<session-count>FAKEsess1</session-count>",
            "<session><token>FAKEsess1</token></session>",
        ] {
            let got = redact_xml(xml).unwrap();
            assert!(!got.contains("FAKEsess1"), "{xml} -> {got}");
        }
    }

    #[test]
    fn json_session_keywords_pass_through_with_benign_values() {
        let mut v = serde_json::json!({
            "limit-session": {"source-ip-based": 100, "destination-ip-based": "200"},
            "then": {"log": {"session-init": [null], "session-close": [null]}},
            "after": "kept"
        });
        let want = v.clone();
        redact_json_value(&mut v);
        assert_eq!(v, want);
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn json_session_keyword_with_secret_content_is_still_redacted() {
        let mut v = serde_json::json!({"limit-session": "FAKEabc"});
        redact_json_value(&mut v);
        assert_eq!(v["limit-session"], "[REDACTED]");
        let mut v = serde_json::json!({"limit-session": {"password": "FAKEpw"}});
        redact_json_value(&mut v);
        assert_eq!(v["limit-session"]["password"], "[REDACTED]");
        let mut v = serde_json::json!({"limit-session": {"note": "FAKEabc"}});
        redact_json_value(&mut v);
        assert_eq!(v["limit-session"]["note"], "[REDACTED]");
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn json_real_session_keys_are_still_redacted() {
        for key in [
            "session",
            "session-id",
            "session-token",
            "session-key",
            "session-count",
        ] {
            let mut v = serde_json::json!({ key: "FAKEsess1" });
            redact_json_value(&mut v);
            assert_eq!(v[key], "[REDACTED]", "{key}");
        }
        let mut v = serde_json::json!({"limit-session": {"session-id": 4242}});
        redact_json_value(&mut v);
        assert_eq!(v["limit-session"]["session-id"], "[REDACTED]");
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn json_junos_only_secret_keys_are_redacted() {
        // Verbatim fixture from mecmcp#591.
        let mut v = serde_json::json!({"configuration":{"snmp":{"v3":{"usm":{"local-engine":{"user":[{"name":"u","authentication-sha":{"authentication-key":"x"},"privacy-aes128":{"privacy-key":"Zq9wXv7LmP"}}]}}}}}}); // gitleaks:allow -- fabricated fixture, not a real key
        redact_json_value(&mut v);
        let user = &v["configuration"]["snmp"]["v3"]["usm"]["local-engine"]["user"][0];
        assert_eq!(user["name"], "u");
        assert_eq!(
            user["authentication-sha"]["authentication-key"],
            "[REDACTED]"
        );
        assert_eq!(user["privacy-aes128"]["privacy-key"], "[REDACTED]");
        for key in ["privacy-password", "authentication-password"] {
            let mut v = serde_json::json!({ key: "FAKEpw" }); // gitleaks:allow -- fabricated fixture, not a real password
            redact_json_value(&mut v);
            assert_eq!(v[key], "[REDACTED]", "{key}");
        }
    }

    #[test]
    fn json_junos_only_key_with_data_shape_and_crypt_is_redacted() {
        let mut v = serde_json::json!({"privacy-key": [{"data": "FAKEplain"}]}); // gitleaks:allow -- fabricated fixture, not a real key
        redact_json_value(&mut v);
        assert!(!v.to_string().contains("FAKEplain"));
        let mut v = serde_json::json!({"privacy-key": "$9$FAKEcrypt"}); // gitleaks:allow -- fabricated Junos $9$ fixture, not a real key
        redact_json_value(&mut v);
        assert!(!v.to_string().contains("FAKEcrypt"));
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn generic_json_does_not_redact_junos_only_key() {
        let mut v = serde_json::json!({"privacy-key": "FAKEplainpriv"}); // gitleaks:allow -- fabricated fixture, not a real key
        crate::redact_json_value(&mut v);
        assert_eq!(v["privacy-key"], "FAKEplainpriv");
    }

    #[test]
    #[allow(clippy::indexing_slicing)]
    fn json_bare_generic_field_names_are_not_extra_secret_keys() {
        let mut v = serde_json::json!({"value": "plain device output"});
        let want = v.clone();
        redact_json_value(&mut v);
        assert_eq!(v, want);
        // Parity: generic and Junos paths agree on `value`.
        let mut generic = serde_json::json!({"value": "x"});
        crate::redact_json_value(&mut generic);
        let mut junos = serde_json::json!({"value": "x"});
        redact_json_value(&mut junos);
        assert_eq!(generic, junos);
        assert_eq!(junos["value"], "x");
        // `key` is generic-denylisted already, so it stays masked as before.
        let mut v = serde_json::json!({"key": "x"});
        redact_json_value(&mut v);
        assert_eq!(v["key"], "[REDACTED]");
        let mut v = serde_json::json!({"value": {"privacy-key": "Zq9wXv7LmP"}}); // gitleaks:allow -- fabricated fixture, not a real key
        redact_json_value(&mut v);
        assert_eq!(v["value"]["privacy-key"], "[REDACTED]");
        let mut v = serde_json::json!([{"router":"r1","commands":[{"command":"show security flow session summary","ok":true,"value":"Valid sessions: 12"}]}]);
        let want = v.clone();
        redact_json_value(&mut v);
        assert_eq!(v, want);
    }

    #[test]
    fn json_string_values_get_junos_log_vocabulary() {
        let mut v = serde_json::json!({"value": "set snmp v3 usm local-engine user u privacy-aes128 privacy-key Zq9wXv7LmP"}); // gitleaks:allow -- fabricated fixture, not a real key
        redact_json_value(&mut v);
        assert!(!v.to_string().contains("Zq9wXv7LmP"), "{v}"); // gitleaks:allow -- fabricated fixture, not a real key
        for text in [
            "Valid sessions: 12\nthen log session-init",
            "plain device output",
        ] {
            let mut v = serde_json::json!({ "value": text });
            let want = v.clone();
            redact_json_value(&mut v);
            assert_eq!(v, want, "{text}");
        }
    }

    #[test]
    fn xml_attribute_values_and_comments_get_the_generic_text_floor() {
        let input = r#"<root note="password: FAKEpw" src="ftp://u:FAKEup@h/" name="ge-0/0/0"><!-- token=FAKEtok --></root>"#; // gitleaks:allow -- fabricated fixture, not a real credential
        let mut json = serde_json::json!({ "value": input });
        redact_json_value(&mut json);
        let via_json = json
            .pointer("/value")
            .and_then(serde_json::Value::as_str)
            .unwrap();
        let want = r#"<root note="password: [REDACTED]" src="ftp://u:[REDACTED]@h/" name="ge-0/0/0"><!-- token=[REDACTED]--></root>"#;
        for out in [redact_xml(input).unwrap().as_str(), via_json] {
            assert_eq!(out, want);
            let mut reader = quick_xml::Reader::from_str(out);
            while !matches!(reader.read_event().unwrap(), quick_xml::events::Event::Eof) {}
        }
        let benign = r#"<x name="ge-0/0/0" desc="uplink to core" href="a.xsl"><!-- managed by ansible --></x>"#;
        assert_eq!(redact_xml(benign).unwrap(), benign);
    }

    #[test]
    fn json_xml_string_values_are_redacted_structurally() {
        let xml = r#"<rpc-reply><output>set snmp v3 usm local-engine user u privacy-aes128 privacy-key "Zq9wXv7LmP"</output><user password="x"/></rpc-reply>"#; // gitleaks:allow -- fabricated fixture, not a real key
        let not_xml = r#"<not xml privacy-key "Zq9wXv7LmP""#; // gitleaks:allow -- fabricated fixture, not a real key
        let mut v = serde_json::json!({"commands": [
            {"command": "show configuration | display xml", "value": xml},
            {"command": "show snmp", "value": not_xml},
            {"command": "show security flow session summary", "value": "Valid sessions: 12"},
            {"command": "show interfaces terse", "value": "ge-0/0/0 up up"},
        ]});
        redact_json_value(&mut v);
        let value = |i: usize| {
            v.pointer(&format!("/commands/{i}/value"))
                .and_then(serde_json::Value::as_str)
                .unwrap()
                .to_owned()
        };
        let out = value(0);
        assert_eq!(
            out,
            r#"<rpc-reply><output>set snmp v3 usm local-engine user u privacy-aes128 privacy-key [REDACTED]</output><user password="[REDACTED]"/></rpc-reply>"#
        );
        let mut reader = quick_xml::Reader::from_str(&out);
        while !matches!(reader.read_event().unwrap(), quick_xml::events::Event::Eof) {}
        assert_eq!(value(1), scan_junos_text(not_xml));
        assert!(!value(1).contains("Zq9wXv7LmP"), "{v}"); // gitleaks:allow -- fabricated fixture, not a real key
        assert_eq!(value(2), "Valid sessions: 12");
        assert_eq!(value(3), "ge-0/0/0 up up");
    }

    #[test]
    fn xml_text_nodes_get_junos_log_vocabulary_and_stay_well_formed() {
        let input = r#"<rpc-reply><output>set snmp v3 usm local-engine user u privacy-aes128 privacy-key "Zq9wXv7LmP"</output><user password="x"/></rpc-reply>"#; // gitleaks:allow -- fabricated fixture, not a real key
        let out = redact_xml(input).unwrap();
        assert!(!out.contains("Zq9wXv7LmP"), "{out}"); // gitleaks:allow -- fabricated fixture, not a real key
        assert!(redact_xml(&out).is_ok(), "re-parse failed: {out}");
        assert!(
            out.contains("</output>") && out.contains("</rpc-reply>"),
            "{out}"
        );
        let cdata = redact_xml(
            r#"<o><![CDATA[set snmp v3 usm local-engine user u privacy-aes128 privacy-key "Zq9wXv7LmP"]]></o>"#, // gitleaks:allow -- fabricated fixture, not a real key
        )
        .unwrap();
        assert!(!cdata.contains("Zq9wXv7LmP"), "{cdata}"); // gitleaks:allow -- fabricated fixture, not a real key
        let kept = "<output>Valid sessions: 12</output>";
        assert_eq!(redact_xml(kept).unwrap(), kept);
    }

    #[test]
    fn xml_cdata_scan_output_cannot_close_the_section_early() {
        // The scan masks only the quoted token, so `"…"]>` becomes `[REDACTED]]>`;
        // written as one CDATA body that would end the section and expose `<inj/>`.
        let input = r#"<o><![CDATA[privacy-key "Zq9wXv7LmP"]><inj a="1"/>]]></o>"#; // gitleaks:allow -- fabricated fixture, not a real key
        let out = redact_xml(input).unwrap();
        assert!(!out.contains("Zq9wXv7LmP"), "{out}"); // gitleaks:allow -- fabricated fixture, not a real key
        let mut reader = quick_xml::Reader::from_str(&out);
        let (mut elements, mut cdata) = (0, String::new());
        loop {
            match reader.read_event().unwrap() {
                quick_xml::events::Event::Start(_) | quick_xml::events::Event::Empty(_) => {
                    elements += 1;
                }
                quick_xml::events::Event::CData(c) => cdata.push_str(&c.into_inner()),
                quick_xml::events::Event::Eof => break,
                _ => {}
            }
        }
        assert_eq!(elements, 1, "injected element parsed as markup: {out}");
        assert_eq!(cdata, r#"privacy-key [REDACTED]]><inj a="1"/>"#, "{out}");
    }

    #[test]
    fn generic_xml_does_not_apply_junos_log_vocabulary() {
        let input =
            r#"<o>set snmp v3 usm local-engine user u privacy-aes128 privacy-key "Zq9wXv7LmP"</o>"#; // gitleaks:allow -- fabricated fixture, not a real key
        let out = crate::redact_xml_str(input).unwrap();
        assert!(out.contains("Zq9wXv7LmP"), "{out}"); // gitleaks:allow -- fabricated fixture, not a real key
    }

    #[test]
    fn xml_artefact_is_the_structural_result_without_a_text_rescan() {
        let input = r#"<rpc-reply><output>set snmp v3 usm local-engine user u privacy-aes128 privacy-key "Zq9wXv7LmP"</output><user password="x"/></rpc-reply>"#; // gitleaks:allow -- fabricated fixture, not a real key
        let out = redact_log_artefact(input).unwrap();
        assert_eq!(out, redact_xml(input).unwrap());
        assert_eq!(
            out,
            r#"<rpc-reply><output>set snmp v3 usm local-engine user u privacy-aes128 privacy-key [REDACTED]</output><user password="[REDACTED]"/></rpc-reply>"#
        );
        assert!(redact_xml(&out).is_ok(), "re-parse failed: {out}");
    }

    #[test]
    fn xml_attributes_named_by_a_secret_key_are_masked_structurally() {
        let input = r#"<user privacy-key="Zq9wXv7LmP" password="FAKEpw" name="u"/>"#; // gitleaks:allow -- fabricated fixture, not a real key
        let want = r#"<user privacy-key="[REDACTED]" password="[REDACTED]" name="u"/>"#;
        let out = redact_xml(input).unwrap();
        assert_eq!(out, want);
        assert!(redact_xml(&out).is_ok(), "re-parse failed: {out}");
        assert_eq!(redact_log_artefact(input).unwrap(), want);
        // Vendor gating: the generic pass does not know `privacy-key`.
        let generic = crate::redact_xml_str(input).unwrap();
        assert!(generic.contains("Zq9wXv7LmP"), "{generic}"); // gitleaks:allow -- fabricated fixture, not a real key
    }

    #[test]
    fn xml_cli_text_in_attribute_values_and_comments_is_masked() {
        let input =
            r#"<x msg="set snmp community FAKEattr"><!-- set snmp community FAKEnote --></x>"#; // gitleaks:allow -- fabricated fixture, not a real community string
        let out = redact_log_artefact(input).unwrap();
        // The generic scan masks a value to the end of its line, trailing space included.
        assert_eq!(
            out,
            r#"<x msg="set snmp community [REDACTED]"><!-- set snmp community [REDACTED]--></x>"#
        );
        assert!(redact_xml(&out).is_ok(), "re-parse failed: {out}");
        // The generic pass leaves attribute values and comments to its shape checks.
        assert_eq!(crate::redact_xml_str(input).unwrap(), input);
    }

    #[test]
    fn xml_key_in_text_and_value_in_cdata_are_masked() {
        for input in [
            "<o>set snmp privacy-key <![CDATA[Zq9wXv7LmP]]></o>", // gitleaks:allow -- fabricated fixture, not a real key
            "<o>set snmp privacy-key &quot;<![CDATA[Zq9wXv7LmP]]>&quot;</o>", // gitleaks:allow -- fabricated fixture, not a real key
        ] {
            let out = redact_xml(input).unwrap();
            assert!(!out.contains("Zq9wXv7LmP"), "{out}"); // gitleaks:allow -- fabricated fixture, not a real key
            assert!(out.ends_with("</o>"), "{out}");
            assert!(redact_xml(&out).is_ok(), "re-parse failed: {out}");
        }
    }

    #[test]
    fn xml_text_cdata_text_run_keeps_a_session_line() {
        let out = redact_xml("<o>Valid sessions: <![CDATA[12]]>\nend</o>").unwrap();
        assert_eq!(out, "<o>Valid sessions: 12\nend</o>");
        assert!(redact_xml(&out).is_ok(), "re-parse failed: {out}");
    }

    #[test]
    fn xml_secret_pi_is_dropped_and_doctype_loses_its_subset() {
        for (input, want) in [
            ("<?junos password=FAKEpi?><o/>", "<o/>"), // gitleaks:allow -- fabricated fixture, not a real password
            ("<?junos=password=FAKEtg?><o/>", "<o/>"), // gitleaks:allow -- fabricated fixture, not a real password
            ("<?password:FAKEdt?><x/>", "<x/>"), // gitleaks:allow -- fabricated fixture, not a real password
            (
                r#"<!DOCTYPE x [<!ENTITY e "set snmp community FAKEdt">]><x/>"#, // gitleaks:allow -- fabricated fixture, not a real community string
                "<!DOCTYPE x><x/>",
            ),
            (
                r#"<!DOCTYPE x [<!ENTITY e "pass&#x77;ord=FAKEdt">]><x/>"#,
                "<!DOCTYPE x><x/>",
            ), // gitleaks:allow -- fabricated fixture, not a real password
            (
                r#"<!DOCTYPE a·b [<!ENTITY e "password=FAKEdt">]><a·b/>"#, // gitleaks:allow -- fabricated fixture, not a real password
                "<!DOCTYPE a·b><a·b/>",
            ),
        ] {
            let out = redact_log_artefact(input).unwrap();
            assert_eq!(out, want);
            assert_eq!(redact_xml(input).unwrap(), want);
            let mut reader = quick_xml::Reader::from_str(&out);
            while !matches!(reader.read_event().unwrap(), quick_xml::events::Event::Eof) {}
        }
        for benign in [
            r#"<?xml version="1.0"?><?xml-stylesheet href="a.xsl"?><!DOCTYPE x SYSTEM "x.dtd"><x/>"#,
            "<!DOCTYPE a·b><a·b/>",
        ] {
            assert_eq!(redact_log_artefact(benign).unwrap(), benign);
        }
    }
}
