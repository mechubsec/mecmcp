//! Junos-only preservation of non-secret `session` text around a redaction
//! scan (rustjunosmcp#579). The generic denylist matches `session` as a
//! substring and blanks the rest of the line, which masks counters
//! (`Valid sessions: 12`), config keywords (`then log session-init`) and CLI
//! echoes (`show security flow session summary`). A narrow closed set of
//! those is swapped for opaque markers before the scan and restored after;
//! everything else (`session-id`, `session <value>`, ...) is left to the
//! scan and stays masked (fail closed). All passes are linear in the input:
//! the marker prefix is fixed, and input containing it is not shielded.

#![deny(clippy::indexing_slicing, clippy::string_slice)]

use crate::denylist::{is_denylisted_key, is_inert_session_value, is_session_config_name};
use crate::junos::REDACT_LOG_KEYS;
use std::net::IpAddr;

/// Bare `session`/`sessions` is CLI vocabulary only when the next token is one
/// of these `show security flow session` keywords; `session <value>` stays
/// masked. The prefix and port filters take one address or integer.
const KEYWORD_FOLLOWERS: &[&str] = &[
    "summary",
    "table",
    "extensive",
    "brief",
    "terse",
    "count",
    "destination-prefix",
    "source-prefix",
    "destination-port",
    "source-port",
];

/// Filters whose single argument may be an IPv4/IPv6 address or prefix; it is
/// accepted only as the token directly after one of these.
const ADDRESS_FILTERS: &[&str] = &["destination-prefix", "source-prefix"];

/// Keywords whose single argument may be a bare integer; accepted only as the
/// token directly after one of these.
const NUMERIC_FILTERS: &[&str] = &[
    "source-ip-based",
    "destination-ip-based",
    "destination-port",
    "source-port",
];

/// Words other than numbers and addresses that may follow a shielded keyword
/// within the same statement; anything else may be introducing a value.
const STATEMENT_WORDS: &[&str] = &[
    "session-init",
    "session-close",
    "limit-session",
    "session",
    "sessions",
    "source-ip-based",
    "destination-ip-based",
];

/// Longest digit run accepted as a numeric argument (a limit or count).
/// Opaque stand-in prefix for a preserved span.
const MARKER: &str = "JMCPKEEP";

/// Counter-label words specific to Junos `show security flow session summary`
/// output; kept here rather than in the shared `SESSION_NAME_WORDS` so other
/// vendors' session-name handling is unchanged.
const JUNOS_LABEL_WORDS: &[&str] = &[
    "processed",
    "unicast",
    "multicast",
    "services",
    "offload",
    "use",
    "pending",
    "invalidated",
    "other",
    "states",
];

const MAX_DIGITS: usize = 10;

/// Longest statement tail (in chars) inspected after a shielded keyword;
/// longer tails are not shielded, which keeps the scan linear.
const MAX_STATEMENT_CHARS: usize = 256;

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// Run `scan` over `input` with the closed non-secret `session` text hidden
/// from it.
pub(crate) fn scan_preserving_sessions(input: &str, scan: impl Fn(&str) -> String) -> String {
    // Fail closed: input that already carries the marker stem is scanned
    // as-is, so a marker can never be forged or collide.
    if input.contains(MARKER) {
        return scan(input);
    }
    let prefix = MARKER;
    let mut kept: Vec<String> = Vec::new();
    let mut shielded = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        let content = line.trim_end_matches(['\n', '\r']);
        let (content, ending) = line.split_at(content.len());
        if is_counter_row(content) || is_bfd_row(content) || is_bfd_xml_row(content) {
            // Leading whitespace stays visible so the generic scan's
            // indentation-based carry (YAML blocks) still sees this line.
            let (indent, row) = content.split_at(content.len() - content.trim_start().len());
            shielded.push_str(indent);
            shielded.push_str(&mark(prefix, &mut kept, row));
        } else {
            shield_keywords(content, prefix, &mut kept, &mut shielded);
        }
        shielded.push_str(ending);
    }
    if kept.is_empty() {
        return scan(input);
    }
    restore(&scan(&shielded), prefix, &kept)
}

fn mark(prefix: &str, kept: &mut Vec<String>, text: &str) -> String {
    kept.push(text.to_string());
    format!("{prefix}{}Z", kept.len() - 1)
}

/// Replace every surviving `{prefix}{i}Z` marker with `kept[i]` in one pass.
fn restore(out: &str, prefix: &str, kept: &[String]) -> String {
    let mut res = String::with_capacity(out.len());
    let mut rest = out;
    while let Some(pos) = rest.find(prefix) {
        let (before, from_marker) = rest.split_at(pos);
        res.push_str(before);
        let after = from_marker.get(prefix.len()..).unwrap_or_default();
        let digits = after.bytes().take_while(u8::is_ascii_digit).count();
        let (number, tail) = after.split_at(digits);
        match (
            number.parse::<usize>().ok().and_then(|i| kept.get(i)),
            tail.strip_prefix('Z'),
        ) {
            (Some(original), Some(remaining)) => {
                res.push_str(original);
                rest = remaining;
            }
            _ => {
                res.push_str(prefix);
                rest = after;
            }
        }
    }
    res.push_str(rest);
    res
}

/// A counter row: a label (words joined by whitespace, optional trailing `:`)
/// that is a [`is_session_config_name`] once lowercased and `-`-joined,
/// followed only by inert values (`Valid sessions: 12`, `SESSION_OPEN 1234 0`).
fn is_counter_row(line: &str) -> bool {
    let mut words = line.split_whitespace().peekable();
    let mut label = String::new();
    while let Some(word) = words.next_if(|w| !is_inert_session_value(w.trim_end_matches(':'))) {
        let word = word.strip_suffix(':').unwrap_or(word);
        if !word.chars().all(is_token_char) {
            return false;
        }
        if !label.is_empty() {
            label.push('-');
        }
        label.push_str(&word.to_ascii_lowercase());
    }
    // At least one value: a bare `Total sessions:` is a key that may open a
    // block carrying a secret on the next lines.
    // Junos-local words stand in as `flow`, a shared counter word.
    let label = label
        .split('-')
        .map(|w| {
            if JUNOS_LABEL_WORDS.contains(&w) {
                "flow"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join("-");
    words.peek().is_some() && is_session_config_name(&label) && words.all(is_inert_session_value)
}

/// Pipe words allowed after a `show bfd session` echo; any other pipe
/// (`| match <text>`) could carry a secret and fails closed.
const BFD_ECHO_WORDS: &[&str] = &[
    "detail",
    "extensive",
    "summary",
    "display",
    "xml",
    "json",
    "set",
    "no-more",
];

/// Words allowed in a `Session type:` value (`Single hop BFD`, `Multi hop BFD`).
const BFD_TYPE_WORDS: &[&str] = &["single", "multi", "multihop", "hop", "bfd"];

/// A duration/number token: digits with `:`/`.` separators and at most one
/// trailing unit letter (`00:12:34`, `1d`, `3.000`).
fn is_duration_token(token: &str) -> bool {
    let body = token.trim_end_matches(',');
    let body = body
        .strip_suffix(['d', 'h', 'm', 's', 'w', 'y'])
        .unwrap_or(body);
    body.len() <= 12
        && body.starts_with(|c: char| c.is_ascii_digit())
        && body
            .chars()
            .all(|c| c.is_ascii_digit() || c == ':' || c == '.')
}

/// A closed set of non-secret BFD `show bfd session` text (mecmcp#672): the
/// command echo with display pipes, the `N sessions, N clients` summary and
/// the `Session up/down time` / `Session type` detail lines. Whole-line match
/// over closed vocabularies; a session id (`Session ID: 0x..`), key or any
/// other word fails closed.
fn is_bfd_row(line: &str) -> bool {
    let lower = line.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    // `N sessions, N clients`
    if let [n, "sessions,", m, "clients"] = tokens.as_slice() {
        return is_duration_token(n)
            && !n.contains([':', '.'])
            && !m.contains([':', '.'])
            && is_duration_token(m);
    }
    // Command echo only at line start: any prefix (even `x>`) could be a secret.
    let echo = lower.starts_with("show bfd session").then_some(0);
    if let Some(at) = echo {
        let tail = lower
            .get(at + "show bfd session".len()..)
            .unwrap_or_default();
        return tail
            .split(|c: char| c.is_whitespace() || c == '|')
            .filter(|w| !w.is_empty())
            .all(|w| BFD_ECHO_WORDS.contains(&w));
    }
    // `Session up time <dur>[, previous down time <dur>]` and the down variant
    match tokens.as_slice() {
        ["session", "type:", words @ ..] => {
            !words.is_empty() && words.iter().all(|w| BFD_TYPE_WORDS.contains(w))
        }
        ["session", "up" | "down", "time", rest @ ..] => {
            rest.last().is_some_and(|w| is_duration_token(w))
                && rest.iter().all(|w| {
                    is_duration_token(w) || matches!(*w, "previous" | "up" | "down" | "time")
                })
        }
        _ => false,
    }
}

/// BFD XML containers (`show bfd session [detail] | display xml`): only the
/// Junos `xmlns:junos` / `junos:style` attributes are accepted on them.
const BFD_XML_CONTAINERS: &[&str] = &["bfd-session-information", "bfd-session"];

/// Value shapes for BFD XML leaf elements (mecmcp#678).
#[derive(Clone, Copy)]
enum BfdXmlValue {
    Number,
    Address,
    State,
    Interface,
    Type,
}

/// Closed set of `bfd-session-information` leaf elements and their value
/// shape. An element outside this list, or a value that does not fit its
/// shape (`<sessions>hunter2</sessions>`), is left to the scan and masked.
const BFD_XML_LEAVES: &[(&str, BfdXmlValue)] = &[
    ("sessions", BfdXmlValue::Number),
    ("clients", BfdXmlValue::Number),
    ("cumulative-transmission-rate", BfdXmlValue::Number),
    ("cumulative-reception-rate", BfdXmlValue::Number),
    ("session-neighbor", BfdXmlValue::Address),
    ("session-state", BfdXmlValue::State),
    ("session-interface", BfdXmlValue::Interface),
    ("session-detection-time", BfdXmlValue::Number),
    ("session-transmission-interval", BfdXmlValue::Number),
    ("session-adaptive-multiplier", BfdXmlValue::Number),
    ("session-version", BfdXmlValue::Number),
    ("session-type", BfdXmlValue::Type),
    ("session-up-time", BfdXmlValue::Number),
    ("session-down-time", BfdXmlValue::Number),
];

/// An interface name shape: 1-6 letters, optional `-`, then digit groups of
/// at most 4 digits joined by `/`, `.` or `:` (`ge-0/0/1.0`, `st0.1`).
fn is_interface_name(value: &str) -> bool {
    let rest = value.trim_start_matches(|c: char| c.is_ascii_lowercase());
    let letters = value.len() - rest.len();
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    (1..=6).contains(&letters)
        && rest.split(['/', '.', ':']).all(|group| {
            (1..=4).contains(&group.len()) && group.bytes().all(|b| b.is_ascii_digit())
        })
}

fn is_bfd_xml_value(kind: BfdXmlValue, value: &str) -> bool {
    match kind {
        BfdXmlValue::Number => is_duration_token(value),
        BfdXmlValue::Address => value.parse::<IpAddr>().is_ok(),
        BfdXmlValue::State => matches!(
            value.to_ascii_lowercase().as_str(),
            "up" | "down" | "init" | "admindown" | "failing"
        ),
        BfdXmlValue::Interface => is_interface_name(value),
        BfdXmlValue::Type => {
            let lower = value.to_ascii_lowercase();
            lower.split(' ').all(|w| BFD_TYPE_WORDS.contains(&w))
        }
    }
}

fn is_junos_style_value(value: &str) -> bool {
    matches!(
        value,
        "detail" | "extensive" | "brief" | "terse" | "summary" | "normal"
    )
}

/// `http://xml.juniper.net/junos/<version>/junos`.
fn is_junos_namespace_url(value: &str) -> bool {
    value
        .strip_prefix("http://xml.juniper.net/junos/")
        .and_then(|v| v.strip_suffix("/junos"))
        .is_some_and(|ver| {
            (1..=16).contains(&ver.len())
                && ver.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        })
}

/// `junos:style="word"` or `xmlns:junos="http://xml.juniper.net/junos/<ver>/junos"`.
fn is_junos_xml_attribute(attr: &str) -> bool {
    let Some((name, quoted)) = attr.split_once('=') else {
        return false;
    };
    let Some(value) = quoted.strip_prefix('"').and_then(|q| q.strip_suffix('"')) else {
        return false;
    };
    match name {
        "junos:style" => is_junos_style_value(value),
        "xmlns:junos" => is_junos_namespace_url(value),
        _ => false,
    }
}

/// Structural-XML counterpart of [`is_bfd_xml_row`] (`redact_xml`, also used
/// for XML strings in JSON): waives the `session` name match of a BFD
/// container or leaf ancestor when the innermost element is a BFD container
/// carrying only whitespace or a Junos namespace/style attribute, or a known
/// BFD leaf whose text fits its value shape. Everything else stays masked.
pub(crate) fn bfd_xml_waives(waiver: &crate::xml::Waiver<'_>) -> bool {
    let ancestor_is_bfd = BFD_XML_CONTAINERS.contains(&waiver.ancestor)
        || BFD_XML_LEAVES
            .iter()
            .any(|(leaf, _)| *leaf == waiver.ancestor);
    if !ancestor_is_bfd {
        return false;
    }
    if BFD_XML_CONTAINERS.contains(&waiver.innermost) {
        return match waiver.attr {
            None => waiver.value.trim().is_empty(),
            Some("xmlns:junos") => is_junos_namespace_url(waiver.value),
            Some("junos:style") => is_junos_style_value(waiver.value),
            Some(_) => false,
        };
    }
    waiver.attr.is_none()
        && BFD_XML_LEAVES
            .iter()
            .find(|(leaf, _)| *leaf == waiver.innermost)
            .is_some_and(|(_, kind)| is_bfd_xml_value(*kind, waiver.value))
}

/// A whole line of non-secret BFD XML (mecmcp#678): a container open/close
/// tag, or a known leaf with a value of the right shape. The generic scan
/// reads `session` inside a tag name as a key and blanks the line; this closed
/// vocabulary keeps `show bfd session [detail] | display xml` readable while
/// unknown elements and unfit values stay masked.
fn is_bfd_xml_row(line: &str) -> bool {
    let Some(inner) = line.trim().strip_prefix('<') else {
        return false;
    };
    if let Some(name) = inner.strip_prefix('/').and_then(|c| c.strip_suffix('>')) {
        return BFD_XML_CONTAINERS.contains(&name);
    }
    let Some((open, after)) = inner.split_once('>') else {
        return false;
    };
    let mut words = open.split(' ');
    let name = words.next().unwrap_or_default();
    if BFD_XML_CONTAINERS.contains(&name) {
        return after.is_empty() && words.all(is_junos_xml_attribute);
    }
    let Some((_, kind)) = BFD_XML_LEAVES.iter().find(|(leaf, _)| *leaf == name) else {
        return false;
    };
    open == name
        && after
            .strip_suffix(&format!("</{name}>"))
            .is_some_and(|value| is_bfd_xml_value(*kind, value))
}

/// True when the rest of the line holds only `{}|`, known non-secret keywords,
/// one address after an address filter and one integer after a numeric
/// filter, in every `;` statement. Anything else fails closed (not shielded).
fn statement_is_keywords_only(after: &str) -> bool {
    if after.chars().nth(MAX_STATEMENT_CHARS).is_some() {
        return false;
    }
    after.split(';').all(|statement| {
        let mut previous = "";
        statement
            .split(|c: char| c.is_whitespace() || matches!(c, '{' | '}' | '|'))
            .filter(|w| !w.is_empty())
            .map(str::to_ascii_lowercase)
            .all(|w| {
                let is_number = w.len() <= MAX_DIGITS && w.bytes().all(|b| b.is_ascii_digit());
                let ok = STATEMENT_WORDS.contains(&w.as_str())
                    || KEYWORD_FOLLOWERS.contains(&w.as_str())
                    || (NUMERIC_FILTERS.contains(&previous) && is_number)
                    || (ADDRESS_FILTERS.contains(&previous) && is_address_or_prefix(&w));
                previous = [ADDRESS_FILTERS, NUMERIC_FILTERS, KEYWORD_FOLLOWERS]
                    .iter()
                    .flat_map(|set| set.iter())
                    .find(|k| **k == w)
                    .copied()
                    .unwrap_or("");
                ok
            })
    })
}

fn is_address_or_prefix(word: &str) -> bool {
    let (address, length) = word.split_once('/').unwrap_or((word, "0"));
    address.parse::<IpAddr>().is_ok()
        && length.len() <= 3
        && length.bytes().all(|b| b.is_ascii_digit())
}

/// Status words that may follow a bare key in prose (`pre-shared key
/// mismatch`, `no secret configured`). A closed list: any other word after a
/// key may be its value (`secret hunter2`) and keeps the whole line masked.
const STATUS_WORDS: &[&str] = &[
    "is",
    "are",
    "was",
    "not",
    "no",
    "configured",
    "unconfigured",
    "mismatch",
    "mismatched",
    "missing",
    "invalid",
    "expired",
    "rotated",
    "pinned",
    "changed",
    "required",
    "empty",
    "absent",
    "present",
    "matches",
    "matched",
    "found",
    "verified",
    "rejected",
];

/// Syslog tags whose name embeds `session`; each is followed by
/// `session created|closed|denied` and then flow fields, not a value.
const RT_FLOW_TAGS: &[&str] = &[
    "rt_flow_session_create",
    "rt_flow_session_close",
    "rt_flow_session_deny",
];

fn is_key_word(token: &str) -> bool {
    is_denylisted_key(token) || REDACT_LOG_KEYS.contains(&token.to_ascii_lowercase().as_str())
}

/// Whether `rest` (what follows a key token on its line) is prose: empty, or
/// whitespace-separated words that are all [`STATUS_WORDS`] or further keys,
/// ending in a status word. Anything else may be the key's value.
fn is_prose_tail(rest: &str) -> bool {
    let mut last_is_status = true;
    for word in rest.split_whitespace() {
        let word = word.trim_end_matches(['.', ',', ';']).to_ascii_lowercase();
        last_is_status = STATUS_WORDS.contains(&word.as_str());
        if !last_is_status && !(word.chars().all(is_token_char) && is_key_word(&word)) {
            return false;
        }
    }
    last_is_status
}

/// `ID: <digits>` after `Session`, as printed by `show security flow
/// session`: the id is a plain integer, not session secret material.
fn is_flow_session_id_row(after: &str) -> bool {
    let trimmed = after.trim_start();
    let Some(rest) = trimmed
        .get(..3)
        .filter(|label| label.eq_ignore_ascii_case("id:"))
        .and_then(|_| trimmed.get(3..))
    else {
        return false;
    };
    let rest = rest.trim_start();
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (number, tail) = rest.split_at(digits);
    !number.is_empty()
        && is_inert_session_value(number)
        && tail
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || c == ',')
}

/// `State: <state>` after `Session`, as printed by `show security flow
/// session`; only these states, then the end of the line or a `,`.
fn is_flow_session_state_row(after: &str) -> bool {
    let trimmed = after.trim_start();
    let Some(rest) = trimmed
        .get(..6)
        .filter(|label| label.eq_ignore_ascii_case("state:"))
        .and_then(|_| trimmed.get(6..))
    else {
        return false;
    };
    let rest = rest.trim_start();
    let end = rest.find(|c: char| !is_token_char(c)).unwrap_or(rest.len());
    let (state, tail) = rest.split_at(end);
    ["valid", "invalid", "pending"].contains(&state.to_ascii_lowercase().as_str())
        && (tail.trim().is_empty() || tail.starts_with(','))
}

/// `Manager` after `Key`, then nothing or a `[<release>]`, as in the `show
/// version` line `JUNOS Key Manager [20260619.173755_builder_junos_262_r1]`.
fn is_key_manager(after: &str) -> bool {
    let mut words = after.split_whitespace();
    let named = words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("manager"));
    let release = words.next();
    named
        && words.next().is_none()
        && release.is_none_or(|r| {
            r.strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .is_some_and(|r| r.chars().all(|c| is_token_char(c) || c == '.'))
        })
}

/// Append `line` to `out`, replacing each shielded keyword token by a marker.
fn shield_keywords(line: &str, prefix: &str, kept: &mut Vec<String>, out: &mut String) {
    let upper = line.to_ascii_lowercase();
    let has_rt_flow_tag = RT_FLOW_TAGS.iter().any(|tag| upper.contains(tag));
    // A key earlier on the line may own a later word as its value, so prose
    // shielding below applies only while no key has been seen.
    let mut seen_key = false;
    let mut seen_word = false;
    let mut rest = line;
    while !rest.is_empty() {
        let start = rest.find(is_token_char).unwrap_or(rest.len());
        let (gap, from_token) = rest.split_at(start);
        out.push_str(gap);
        let end = from_token
            .find(|c: char| !is_token_char(c))
            .unwrap_or(from_token.len());
        let (token, after) = from_token.split_at(end);
        if token.is_empty() {
            return;
        }
        let lower = token.to_ascii_lowercase();
        let is_key = is_key_word(token);
        let shield_it = match lower.as_str() {
            "session-init" | "session-close" | "limit-session" => statement_is_keywords_only(after),
            "session" | "sessions" => {
                let next = after.trim_start_matches([' ', '\t']);
                let next_end = next.find(|c: char| !is_token_char(c)).unwrap_or(next.len());
                let next_word = next.split_at(next_end).0.to_ascii_lowercase();
                (KEYWORD_FOLLOWERS.contains(&next_word.as_str())
                    && statement_is_keywords_only(after))
                    || (has_rt_flow_tag
                        && matches!(next_word.as_str(), "created" | "closed" | "denied"))
                    || is_flow_session_id_row(after)
                    || is_flow_session_state_row(after)
            }
            "key" => is_key_manager(after),
            tag if RT_FLOW_TAGS.contains(&tag) => after.starts_with(':'),
            _ => false,
        } || (
            // Prose: a key with nothing after it, or only status words, owns
            // no value. `key=`/`key:` attached to the token is never prose.
            is_key
                && seen_word
                && !seen_key
                && after.chars().next().is_none_or(char::is_whitespace)
                && is_prose_tail(after)
        );
        if shield_it {
            out.push_str(&mark(prefix, kept, token));
        } else {
            out.push_str(token);
            seen_key |= is_key;
        }
        seen_word = true;
        rest = after;
    }
}
