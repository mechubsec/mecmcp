//! Skill serving (mecmcp#662): SEP-2640 `skill://` resources plus fallback tools for
//! clients that do not load MCP skills, with section reads.
//!
//! A server holds one [`SkillTools`] built from its `--skills-dir`:
//!
//! - **SEP-2640**: delegate `skills/list`, `skills/get`, `resources/list`,
//!   `resources/read` and `resources/directory/read` to [`SkillTools::catalog`], and
//!   declare `enable_resources().enable_skills_with_directory_read()`.
//! - **Fallback tools**: register `list_<prefix>_skills` and `read_<prefix>_skill`
//!   ([`SkillTools::list_tool_name`], [`SkillTools::read_tool_name`], descriptions from
//!   [`SkillTools::list_description`] and [`SkillTools::read_description`]) and have each
//!   call [`SkillTools::list_call`] / [`SkillTools::read_call`]. Both check tool scope and
//!   write one audit record, like any other read tool.
//!
//! ## Section reads
//!
//! `read` takes an optional `section`: absent returns the whole file (so a server moving
//! from its own copy of this code sees no change), `""` returns the heading outline, and
//! a heading's title returns that heading and everything under it. A title that matches
//! nothing is an error that lists the headings, so one retry is enough.

use crate::{ToolErrorCode, audit_scope, authorize_tool, tool_error_coded};
use mecmcp_auth::{CallerCtx, Grant};
use rmcp::handler::server::skill_catalog::SkillCatalog;
use rmcp::model::{CallToolResult, ContentBlock, ResourceContents};
use std::path::Path;
use std::sync::Arc;

/// Why a skill read was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SkillReadError {
    /// The name, path or section argument is malformed or not applicable.
    #[error("{0}")]
    Invalid(String),
    /// No such skill file, or no such section in it.
    #[error("{0}")]
    NotFound(String),
}

/// A skill catalog plus the fallback tools that expose it.
#[derive(Debug, Clone)]
pub struct SkillTools {
    catalog: Arc<SkillCatalog>,
    prefix: String,
    // `audit_scope` takes `&'static str`; the two names are built once per process
    // from the server's prefix and leaked, which is bounded (two short strings).
    list_tool: &'static str,
    read_tool: &'static str,
}

impl SkillTools {
    /// Wrap `catalog`; `prefix` (such as `junos`) names the fallback tools
    /// `list_<prefix>_skills` and `read_<prefix>_skill`.
    #[must_use]
    pub fn new(catalog: Arc<SkillCatalog>, prefix: &str) -> Self {
        let leak = |name: String| -> &'static str { Box::leak(name.into_boxed_str()) };
        Self {
            catalog,
            prefix: prefix.to_owned(),
            list_tool: leak(format!("list_{prefix}_skills")),
            read_tool: leak(format!("read_{prefix}_skill")),
        }
    }

    /// Load every skill below `dir`. A missing or unreadable directory, or one with no
    /// skills, returns `None` so the server starts without the skills extension. Blocking
    /// I/O: from async code call it inside `spawn_blocking`.
    #[must_use]
    pub fn load(dir: &Path, prefix: &str) -> Option<Self> {
        let catalog = match SkillCatalog::from_dir(dir) {
            Ok(catalog) => catalog,
            Err(error) => {
                tracing::info!(dir = %dir.display(), %error, "no skills loaded");
                return None;
            }
        };
        let count = catalog.skills().len();
        if count == 0 {
            tracing::info!(dir = %dir.display(), "skills directory holds no skills");
            return None;
        }
        tracing::info!(dir = %dir.display(), count, "loaded skills");
        Some(Self::new(Arc::new(catalog), prefix))
    }

    /// The catalog, for the SEP-2640 handler methods.
    #[must_use]
    pub fn catalog(&self) -> &Arc<SkillCatalog> {
        &self.catalog
    }

    /// `list_<prefix>_skills`.
    #[must_use]
    pub fn list_tool_name(&self) -> &'static str {
        self.list_tool
    }

    /// `read_<prefix>_skill`.
    #[must_use]
    pub fn read_tool_name(&self) -> &'static str {
        self.read_tool
    }

    /// Description for the list tool, in the `docs/TOOL-DESCRIPTIONS.md` convention.
    #[must_use]
    pub fn list_description(&self) -> String {
        format!(
            "Use for: listing the {p} skills this server carries (workflow and judgement \
             guidance that goes with the tools); returns [{{name, description, uri}}]. Use \
             when your client does not surface MCP skills itself. NOT for reading a skill \
             (use {r} instead). Read-only.",
            p = self.prefix,
            r = self.read_tool,
        )
    }

    /// Description for the read tool.
    #[must_use]
    pub fn read_description(&self) -> String {
        format!(
            "Use for: reading a {p} skill file by name (see {l}). `path` is relative to \
             the skill directory and defaults to SKILL.md. `section` is optional: omit it \
             for the whole file, pass \"\" for the heading outline, or pass a heading title \
             for that section only. NOT for discovering skills (use {l} instead). Absolute \
             paths and `..` are refused. Read-only.",
            p = self.prefix,
            l = self.list_tool,
        )
    }

    /// The skill list as `[{name, description, uri}]`.
    #[must_use]
    pub fn list(&self) -> serde_json::Value {
        self.catalog
            .skills()
            .iter()
            .map(|skill| {
                serde_json::json!({
                    "name": skill.frontmatter.name,
                    "description": skill.frontmatter.description,
                    "uri": skill.uri,
                })
            })
            .collect()
    }

    /// Text of one skill file, or of one section of it. See the module docs for
    /// `section`. Resolves through the catalog's own `skill://` map, so nothing outside
    /// the loaded skills is reachable; the segment check only gives a clear error for
    /// `..` and absolute paths.
    ///
    /// # Errors
    /// [`SkillReadError::Invalid`] for a malformed name or path, a binary file, or a
    /// section request on a file that is not Markdown; [`SkillReadError::NotFound`] for an
    /// unknown skill file or section.
    pub fn read(
        &self,
        name: &str,
        path: Option<&str>,
        section: Option<&str>,
    ) -> Result<String, SkillReadError> {
        let relative = path.unwrap_or("SKILL.md");
        if !(name.split('/').all(plain_segment) && relative.split('/').all(plain_segment)) {
            return Err(SkillReadError::Invalid(
                "skill name and path must be relative, without `..`, empty segments or \
                 backslashes"
                    .into(),
            ));
        }
        // `list` advertises the frontmatter name, which for a nested skill is not its path,
        // so resolve through the catalog before building the file URI.
        let base = self
            .catalog
            .skills()
            .iter()
            .find(|skill| skill.frontmatter.name == name)
            .and_then(|skill| skill.uri.strip_suffix("SKILL.md").map(str::to_owned))
            .unwrap_or_else(|| format!("skill://{}/", encode_path(name)));
        let uri = format!("{base}{}", encode_path(relative));
        let found = self.catalog.read_resource(&uri).ok_or_else(|| {
            SkillReadError::NotFound(format!(
                "no skill file {uri}; list skills with {}",
                self.list_tool
            ))
        })?;
        let Some(ResourceContents::TextResourceContents { text, .. }) =
            found.contents.into_iter().next()
        else {
            return Err(SkillReadError::Invalid(format!("{uri} is not a text file")));
        };
        let Some(section) = section else {
            return Ok(text);
        };
        if !relative.ends_with(".md") {
            return Err(SkillReadError::Invalid(format!(
                "{uri} is not Markdown, so it has no sections; omit `section`"
            )));
        }
        let outline = outline(&text);
        if section.is_empty() {
            return Ok(outline);
        }
        section_of(&text, section).ok_or_else(|| {
            SkillReadError::NotFound(format!(
                "no section {section:?} in {uri}; headings:\n{outline}"
            ))
        })
    }

    /// The list tool body: scope check, one audit record, result.
    #[must_use]
    pub fn list_call<G: Grant>(
        &self,
        caller: Option<&CallerCtx<G>>,
        write_tools: &[&str],
    ) -> CallToolResult {
        let mut audit = audit_scope(caller, self.list_tool, "read", Vec::new());
        if let Err(denied) = authorize_tool(caller, self.list_tool, write_tools) {
            audit.deny("tool_scope");
            return tool_error_coded(ToolErrorCode::Unauthorized, denied);
        }
        audit.succeed();
        let text = serde_json::to_string_pretty(&self.list()).unwrap_or_else(|e| e.to_string());
        CallToolResult::success(vec![ContentBlock::text(text)])
    }

    /// The read tool body: scope check, one audit record, result. The text is static
    /// skill content, not device output, so it is not passed through the redactor.
    #[must_use]
    pub fn read_call<G: Grant>(
        &self,
        caller: Option<&CallerCtx<G>>,
        write_tools: &[&str],
        name: &str,
        path: Option<&str>,
        section: Option<&str>,
    ) -> CallToolResult {
        let mut audit = audit_scope(caller, self.read_tool, "read", Vec::new());
        if let Err(denied) = authorize_tool(caller, self.read_tool, write_tools) {
            audit.deny("tool_scope");
            return tool_error_coded(ToolErrorCode::Unauthorized, denied);
        }
        match self.read(name, path, section) {
            Ok(text) => {
                audit.meta("output_bytes", text.len() as u64);
                audit.succeed();
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Err(error) => {
                audit.fail(audit_message(&error));
                let code = match error {
                    SkillReadError::Invalid(_) => ToolErrorCode::InvalidArgument,
                    SkillReadError::NotFound(_) => ToolErrorCode::NotFound,
                };
                tool_error_coded(code, error)
            }
        }
    }
}

/// Fixed audit text for a failed read: the error itself echoes the caller's
/// name, path and section, which must not reach the audit record.
fn audit_message(error: &SkillReadError) -> &'static str {
    match error {
        SkillReadError::Invalid(_) => "invalid skill read request",
        SkillReadError::NotFound(_) => "skill file or section not found",
    }
}

/// Percent-encode a path the way the catalog builds its `skill://` keys.
fn encode_path(path: &str) -> String {
    use std::fmt::Write as _;
    let mut encoded = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            encoded.push(char::from(byte));
        } else {
            let _ = write!(encoded, "%{byte:02X}");
        }
    }
    encoded
}

fn plain_segment(part: &str) -> bool {
    !part.is_empty() && part != "." && part != ".." && !part.contains(['\\', '\0'])
}

/// One ATX heading: its level (1-6), title, and the byte range of its line start.
struct Heading<'a> {
    level: usize,
    title: &'a str,
    start: usize,
}

/// ATX headings outside fenced code blocks and outside a leading YAML frontmatter block.
// shortcut: ATX (`#`) headings only, no setext underlines; upgrade if a skill uses them.
fn headings(markdown: &str) -> Vec<Heading<'_>> {
    let mut found = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    let mut offset = 0;
    let mut in_frontmatter = markdown
        .lines()
        .next()
        .is_some_and(|line| line.trim_end() == "---");
    for (index, line) in markdown.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += line.len();
        let trimmed = line.trim_end();
        if in_frontmatter {
            // The opening `---` is line 0; the block ends at the next `---`.
            in_frontmatter = index == 0 || trimmed != "---";
            continue;
        }
        let stripped = trimmed.trim_start();
        let run = stripped
            .bytes()
            .take_while(|&b| matches!(b, b'`' | b'~') && Some(b) == stripped.bytes().next())
            .count();
        if let Some((open_char, open_len)) = fence {
            // A closing fence repeats the opening character at least as many times and
            // carries nothing else; anything shorter is code (CommonMark).
            if run >= open_len
                && stripped.bytes().next() == Some(open_char)
                && stripped[run..].trim().is_empty()
            {
                fence = None;
            }
            continue;
        }
        if run >= 3 {
            fence = Some((stripped.as_bytes()[0], run));
            continue;
        }
        // CommonMark: up to three spaces of indent, 1-6 `#`, then a space.
        let indent = trimmed.bytes().take_while(|&b| b == b' ').count();
        let atx = &trimmed[indent..];
        let level = atx.bytes().take_while(|&b| b == b'#').count();
        if indent <= 3
            && (1..=6).contains(&level)
            && atx[level..].starts_with(' ')
            && !atx[level..].trim().is_empty()
        {
            // Closing hashes only count when whitespace separates them from the title
            // (`# C#` is titled `C#`).
            let text = atx[level..].trim();
            let unhashed = text.trim_end_matches('#');
            let title = if unhashed.is_empty() || unhashed.ends_with(' ') {
                unhashed.trim_end()
            } else {
                text
            };
            found.push(Heading {
                level,
                title,
                start,
            });
        }
    }
    found
}

/// The heading outline, one line per heading, indented two spaces per level below 1.
#[must_use]
pub fn outline(markdown: &str) -> String {
    headings(markdown)
        .iter()
        .map(|h| format!("{}{}", "  ".repeat(h.level - 1), h.title))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The first heading whose title equals `title` (case-insensitive) with everything under
/// it, up to the next heading of the same or a higher level.
#[must_use]
pub fn section_of(markdown: &str, title: &str) -> Option<String> {
    let all = headings(markdown);
    let index = all
        .iter()
        .position(|h| h.title.eq_ignore_ascii_case(title.trim()))?;
    let end = all[index + 1..]
        .iter()
        .find(|h| h.level <= all[index].level)
        .map_or(markdown.len(), |h| h.start);
    Some(markdown[all[index].start..end].trim_end().to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use mecmcp_auth::{ActorType, NoGrant, ScopeSet};
    use std::fs;

    const GUIDE: &str = "---\nname: demo\ndescription: A demo.\n---\n# Demo\nintro\n\
        ## Setup\nstep one\n```sh\n# not a heading\n```\n### Detail\nfine print\n\
        ## Usage\nrun it\n";

    fn tools() -> (tempfile::TempDir, SkillTools) {
        let dir = tempfile::tempdir().unwrap();
        let skill = dir.path().join("demo");
        fs::create_dir(&skill).unwrap();
        fs::write(skill.join("SKILL.md"), GUIDE).unwrap();
        fs::write(skill.join("data.json"), "{}").unwrap();
        fs::write(dir.path().join("secret.txt"), "outside").unwrap();
        let tools = SkillTools::load(dir.path(), "junos").unwrap();
        (dir, tools)
    }

    #[test]
    fn nested_skills_and_awkward_file_names_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("group").join("inner");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            nested.join("SKILL.md"),
            "---\nname: inner\ndescription: d\n---\n# Inner\n",
        )
        .unwrap();
        fs::write(nested.join("some notes.md"), "# Notes\n").unwrap();
        let tools = SkillTools::load(dir.path(), "x").unwrap();
        assert_eq!(
            tools.read("inner", None, None).unwrap(),
            "---\nname: inner\ndescription: d\n---\n# Inner\n"
        );
        assert_eq!(
            tools
                .read("inner", Some("some notes.md"), Some(""))
                .unwrap(),
            "Notes"
        );
    }

    #[test]
    fn heading_edge_cases_follow_commonmark() {
        // A thematic break is not frontmatter; `C#` keeps its hash; three spaces of indent
        // still make a heading, four make code.
        let text = "----\n# Setup\nsteps\n  # Usage\nother\n## C#\nx\n## Done ##\n    # code\n";
        assert_eq!(outline(text), "Setup\nUsage\n  C#\n  Done");
        assert_eq!(section_of(text, "C#").unwrap(), "## C#\nx");
        assert!(!section_of(text, "Setup").unwrap().contains("other"));
    }

    #[test]
    fn a_longer_fence_is_not_closed_by_a_shorter_one() {
        let text = "# A\n````md\n```\n## Fake\n```\n````\n## B\n";
        assert_eq!(outline(text), "A\n  B");
        assert!(section_of(text, "A").unwrap().contains("## Fake"));
    }

    #[test]
    fn missing_or_empty_directory_loads_nothing() {
        let empty = tempfile::tempdir().unwrap();
        assert!(SkillTools::load(empty.path(), "x").is_none());
        assert!(SkillTools::load(&empty.path().join("nope"), "x").is_none());
    }

    #[test]
    fn names_follow_the_prefix_and_descriptions_follow_the_convention() {
        let (_dir, tools) = tools();
        assert_eq!(tools.list_tool_name(), "list_junos_skills");
        assert_eq!(tools.read_tool_name(), "read_junos_skill");
        let listed = [
            rmcp::model::Tool::new(
                tools.list_tool_name(),
                tools.list_description(),
                Arc::new(serde_json::Map::new()),
            ),
            rmcp::model::Tool::new(
                tools.read_tool_name(),
                tools.read_description(),
                Arc::new(serde_json::Map::new()),
            ),
        ];
        crate::assert_tool_descriptions(&listed, &[tools.list_tool_name(), tools.read_tool_name()]);
    }

    #[test]
    fn list_returns_name_description_uri() {
        let (_dir, tools) = tools();
        let listed = tools.list();
        assert_eq!(listed[0]["name"], "demo");
        assert_eq!(listed[0]["description"], "A demo.");
        assert_eq!(listed[0]["uri"], "skill://demo/SKILL.md");
    }

    #[test]
    fn read_without_section_is_the_whole_file() {
        let (_dir, tools) = tools();
        assert_eq!(tools.read("demo", None, None).unwrap(), GUIDE);
        assert_eq!(tools.read("demo", Some("data.json"), None).unwrap(), "{}");
    }

    #[test]
    fn empty_section_is_the_outline_and_code_fences_are_not_headings() {
        let (_dir, tools) = tools();
        assert_eq!(
            tools.read("demo", None, Some("")).unwrap(),
            "Demo\n  Setup\n    Detail\n  Usage"
        );
    }

    #[test]
    fn a_section_includes_its_subsections_and_stops_at_the_next_sibling() {
        let (_dir, tools) = tools();
        let setup = tools.read("demo", None, Some("setup")).unwrap();
        assert!(setup.starts_with("## Setup"), "{setup}");
        assert!(setup.contains("# not a heading") && setup.contains("fine print"));
        assert!(!setup.contains("run it"), "{setup}");
    }

    #[test]
    fn unknown_section_lists_the_headings() {
        let (_dir, tools) = tools();
        let error = tools.read("demo", None, Some("nope")).unwrap_err();
        assert!(
            matches!(&error, SkillReadError::NotFound(m) if m.contains("Usage")),
            "{error}"
        );
    }

    #[test]
    fn audit_message_never_echoes_caller_input() {
        let (_dir, tools) = tools();
        let secret = "s3cret-token-xyz";
        for error in [
            tools.read("demo", None, Some(secret)).unwrap_err(),
            tools.read("demo", Some(secret), None).unwrap_err(),
        ] {
            assert!(error.to_string().contains(secret), "premise: {error}");
            assert!(!audit_message(&error).contains(secret));
        }
    }

    #[test]
    fn section_on_a_non_markdown_file_is_invalid() {
        let (_dir, tools) = tools();
        let error = tools.read("demo", Some("data.json"), Some("")).unwrap_err();
        assert!(matches!(error, SkillReadError::Invalid(_)));
    }

    #[test]
    fn paths_cannot_leave_the_skill_directory() {
        let (_dir, tools) = tools();
        for (name, path) in [
            ("..", None),
            ("demo", Some("../../secret.txt")),
            ("demo", Some("/etc/passwd")),
            ("", None),
        ] {
            assert!(
                matches!(
                    tools.read(name, path, None),
                    Err(SkillReadError::Invalid(_))
                ),
                "{name} {path:?}"
            );
        }
        assert!(matches!(
            tools.read("demo", Some("missing.md"), None),
            Err(SkillReadError::NotFound(_))
        ));
    }

    fn caller(tools: ScopeSet) -> CallerCtx<NoGrant> {
        CallerCtx {
            token_name: "t".to_owned(),
            devices: ScopeSet::Wildcard,
            tools,
            grant: None,
            provider: None,
            provider_tier: None,
            on_behalf_of: None,
            actor_type: ActorType::Human,
            oidc_subject: None,
            verified_approver: None,
            verified_proposer: None,
            client_name: None,
            model_id: None,
            session_id: None,
            request_id: uuid::Uuid::new_v4(),
            oauth: None,
            token_created_at: None,
            token_expires_at: None,
        }
    }

    #[test]
    fn tool_scope_gates_both_calls_and_stdio_is_allowed() {
        let (_dir, tools) = tools();
        let denied = caller(ScopeSet::Allowlist(vec!["other".to_owned()]));
        assert_eq!(tools.list_call(Some(&denied), &[]).is_error, Some(true));
        assert_eq!(
            tools
                .read_call(Some(&denied), &[], "demo", None, None)
                .is_error,
            Some(true)
        );
        let allowed = caller(ScopeSet::Wildcard);
        assert_ne!(tools.list_call(Some(&allowed), &[]).is_error, Some(true));
        assert_ne!(
            tools
                .read_call::<NoGrant>(None, &[], "demo", None, Some("usage"))
                .is_error,
            Some(true)
        );
        assert_eq!(
            tools
                .read_call::<NoGrant>(None, &[], "demo", None, Some("nope"))
                .is_error,
            Some(true)
        );
    }
}
