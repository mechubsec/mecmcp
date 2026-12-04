# Tool descriptions: use for / NOT for / use X instead

A model picking among dozens of tools reads one thing: the description. A
description that only says what a tool does invites the near-miss, where the
model calls the closest-sounding tool for a job a neighbour owns. So an
opted-in tool says three things, in this order:

1. **`Use for`**: the jobs this tool owns.
2. **`NOT for`**: the jobs that sound like it but belong elsewhere.
3. **`use <tool> instead`**: for each of those, the tool that owns it.

```text
Use for: the running or candidate configuration of one device, optionally one
subtree. NOT for live operational state such as interface counters or routes
(use `execute_junos_command` instead) or for change history (use
`list_junos_change_sets` instead). Read-only.
```

## Rules

- The phrases are literal and case-sensitive: `Use for`, `NOT for`, and
  `use <tool> instead` (the last is case-insensitive; backticks around the name
  are fine). They are what the checker looks for, and a model recognises a
  fixed shape faster than a paraphrase.
- `<tool>` must be a real tool on the same server. Name the tool, never a
  category ("use a read tool" tells the model nothing).
- A tool never names itself, and a `NOT for` with no `use <tool> instead`
  after it is incomplete: it says what to avoid without saying where to go.
- Keep the first sentence about the positive job. `NOT for` is a guard rail,
  not the lead.
- Safety notes (read-only, redaction, approval gates) stay after the
  convention text, as before.

Adoption is per tool. A server lists the tools it has converted; the checker
ignores the rest, so a catalogue of fifty tools can move over in small PRs.

## Checking it

`mecmcp-server` ships the check. Call it from a test over the server's own
tool list:

```rust
use mecmcp_server::assert_tool_descriptions;

#[test]
fn converted_tools_follow_the_convention() {
    let tools = handler.tool_router.list_all(); // however the server lists its tools
    assert_tool_descriptions(&tools, &["get_junos_config", "execute_junos_command"]);
}
```

`check_tool_descriptions` returns the violations as `DescriptionViolation
{ tool, problem }` for a caller that wants to report instead of panic. An
opted-in name that is not in the tool list is itself a violation, so a rename
cannot leave a stale opt-in behind.

The check proves the shape and that every `use X instead` resolves to a real
tool. It cannot prove the redirect is the *right* tool; that is review's job.
