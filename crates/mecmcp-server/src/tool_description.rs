//! The tool-description convention (see `docs/TOOL-DESCRIPTIONS.md`) and a
//! checker servers call from a test over their own tool list.
//!
//! A tool that opts in says three things: what to **use it for**, what it is
//! **NOT for**, and which tool to **use instead** for that. A model choosing
//! between forty tools reads only the descriptions; naming the neighbour that
//! owns the other job is what keeps it from calling a near-miss.
//!
//! Opt-in is by name, not by scanning every tool: a server lists the tools it
//! has converted, and the checker holds those to the convention. Tools not
//! listed are not looked at, so adoption can proceed one tool at a time.

use rmcp::model::Tool;

/// One way a tool's description breaks the convention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptionViolation {
    /// The tool name.
    pub tool: String,
    /// What is wrong, in a sentence naming the missing or bad part.
    pub problem: String,
}

/// Tool names that follow "use X instead" in `description`, in order.
///
/// Matches `use <name> instead` case-insensitively; backticks and trailing
/// punctuation around `<name>` are stripped.
fn instead_targets(description: &str) -> Vec<String> {
    // ASCII lowercasing keeps byte offsets identical to the original.
    let lowered = description.to_ascii_lowercase();
    let mut targets = Vec::new();
    for (end, _) in lowered.match_indices(" instead") {
        let mut words = description[..end].split_whitespace().rev();
        let (Some(name), Some(verb)) = (words.next(), words.next()) else {
            continue;
        };
        if !verb
            .trim_start_matches(['(', '`'])
            .eq_ignore_ascii_case("use")
        {
            continue;
        }
        let name = name.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'));
        if !name.is_empty() {
            targets.push(name.to_owned());
        }
    }
    targets
}

/// Check the opted-in tools in `tools` against the convention.
///
/// An opted-in tool's description must contain `Use for`, then `NOT for`, then
/// at least one `use <tool> instead` after the `NOT for`, where `<tool>` is
/// another tool in `tools`. A name in `opted_in` that is not in `tools` is
/// itself a violation (a rename left the opt-in list behind). Returns every
/// violation; empty means conforming.
pub fn check_tool_descriptions(tools: &[Tool], opted_in: &[&str]) -> Vec<DescriptionViolation> {
    let mut violations = Vec::new();
    let mut flag = |tool: &str, problem: String| {
        violations.push(DescriptionViolation {
            tool: tool.to_owned(),
            problem,
        });
    };
    for &name in opted_in {
        let Some(tool) = tools.iter().find(|tool| tool.name == name) else {
            flag(name, "opted in but not in the tool list".into());
            continue;
        };
        let description = tool.description.as_deref().unwrap_or_default();
        let use_for = description.find("Use for");
        if use_for.is_none() {
            flag(name, "missing `Use for`".into());
        }
        let Some(not_for) = description.find("NOT for") else {
            flag(name, "missing `NOT for`".into());
            continue;
        };
        if use_for.is_some_and(|at| at > not_for) {
            flag(name, "`Use for` must come before `NOT for`".into());
        }
        let targets = instead_targets(&description[not_for..]);
        if targets.is_empty() {
            flag(name, "no `use <tool> instead` after `NOT for`".into());
        }
        for target in targets {
            if target == name {
                flag(name, "names itself in `use <tool> instead`".into());
            } else if !tools.iter().any(|other| other.name == target.as_str()) {
                flag(
                    name,
                    format!("`use {target} instead` names no tool in the list"),
                );
            }
        }
    }
    violations
}

/// [`check_tool_descriptions`] for a test: panics listing every violation.
///
/// # Panics
/// When any opted-in tool breaks the convention.
pub fn assert_tool_descriptions(tools: &[Tool], opted_in: &[&str]) {
    let violations = check_tool_descriptions(tools, opted_in);
    assert!(
        violations.is_empty(),
        "tool descriptions break the convention:\n{}",
        violations
            .iter()
            .map(|v| format!("  {}: {}", v.tool, v.problem))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn tool(name: &'static str, description: &'static str) -> Tool {
        Tool::new(name, description, Arc::new(serde_json::Map::new()))
    }

    const GOOD: &str = "Use for: a device's running config. NOT for live state \
        (use `run_command` instead) or history.";

    fn tools() -> Vec<Tool> {
        vec![
            tool("get_config", GOOD),
            tool("run_command", "Runs a command."),
        ]
    }

    fn problems(tools: &[Tool], opted_in: &[&str]) -> Vec<String> {
        check_tool_descriptions(tools, opted_in)
            .into_iter()
            .map(|v| v.problem)
            .collect()
    }

    #[test]
    fn conforming_description_passes() {
        assert_tool_descriptions(&tools(), &["get_config"]);
    }

    #[test]
    fn tools_not_opted_in_are_ignored() {
        assert!(problems(&tools(), &[]).is_empty());
    }

    #[test]
    fn each_missing_part_is_named() {
        let list = vec![
            tool("a", "NOT for x (use b instead)."),
            tool("b", "Use for y."),
            tool("c", "Use for z. NOT for w."),
        ];
        assert_eq!(problems(&list, &["a"]), ["missing `Use for`"]);
        assert_eq!(problems(&list, &["b"]), ["missing `NOT for`"]);
        assert_eq!(
            problems(&list, &["c"]),
            ["no `use <tool> instead` after `NOT for`"]
        );
    }

    #[test]
    fn use_for_must_precede_not_for() {
        let list = vec![
            tool("a", "NOT for x (use b instead). Use for y."),
            tool("b", "b"),
        ];
        assert_eq!(
            problems(&list, &["a"]),
            ["`Use for` must come before `NOT for`"]
        );
    }

    #[test]
    fn instead_must_name_another_listed_tool() {
        let list = vec![tool(
            "a",
            "Use for x. NOT for y (use ghost instead). NOT for z (use a instead).",
        )];
        let found = problems(&list, &["a"]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("ghost"), "{found:?}");
        assert!(found[1].contains("itself"), "{found:?}");
    }

    #[test]
    fn opted_in_name_missing_from_list_is_flagged() {
        assert_eq!(
            problems(&tools(), &["renamed"]),
            ["opted in but not in the tool list"]
        );
    }

    #[test]
    #[should_panic(expected = "get_config: missing `NOT for`")]
    fn assert_panics_with_the_violation() {
        assert_tool_descriptions(&[tool("get_config", "Use for: config.")], &["get_config"]);
    }
}
