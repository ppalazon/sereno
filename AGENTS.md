## Agent skills

### Issue tracker

Issues are Backlog.md tasks under `backlog/`, managed with the `backlog` CLI. Long-form specs are Backlog documents under `backlog/docs/<NN>-<feature>/` (files named by Backlog, `doc-NN - <Title>.md`), managed with `backlog doc`. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five-role vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`) as Backlog task labels. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: one `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

## Toolchain

Tools, versions and tasks: `mise.toml`. Checks and git hooks: `hk.pkl`. Run `mise install` once per clone; its `postinstall` hook runs `setup`.

- All commands go through `mise run <task>`.
- Run `mise run check` before finishing a change. omp has no hk stop-hook, so this line does that job.
- The `hk` MCP server is configured in `.omp/mcp.json`.
- Gaps outside mise: `gpg`/`gpg-agent`/`gpgconf` (GnuPG 2.4+), `Xvfb`, `sshd`, `ssh`, `git`, `openssl` and unprivileged user namespaces are host packages and kernel settings that mise cannot install; the tests need them (`docs/testing.md`). A missing prerequisite makes a test print `SKIPPED:` and pass unless `SERENO_REQUIRE_SECURITY_TESTS=1`, which the `coverage` and `mutants` tasks set.
- If mise cannot isolate the Rust proxies on a host with a read-only mise directory, set `RUSTUP_TOOLCHAIN=1.100.1`.

### hk agent instructions

Inspect and plan before running. Scope checks to changed files with `--files0-from` and use `--cd` to select the project root. Prefer `--safe`, inspect command effects, and require approval for unknown or destructive commands. Consume JSON or JSONL diagnostics while retaining raw output, and always review the diff produced by a fix. MCP clients should use `inspect_project`, `plan`, safe run tools, paged output, and `get_diff` rather than invoking arbitrary shell commands.

<!-- BACKLOG.MD GUIDELINES START -->
<!-- backlog.md-instructions-version: 1.57.4 -->
<CRITICAL_INSTRUCTION>

## Backlog.md Workflow

This project uses Backlog.md for task and project management.

**At the beginning of each conversation in this project, run `backlog instructions overview` before answering or taking action. Re-read it only if you have not read it yet in the current conversation.**

Use the overview to decide whether to search, read, create, or update Backlog tasks.

Before task lifecycle actions, read the matching detailed guide:
- `backlog instructions task-creation` before creating or splitting tasks
- `backlog instructions task-execution` before planning, changing status or assignee, adding a plan or implementation notes, or implementing task work
- `backlog instructions task-finalization` before checking acceptance criteria, writing final summaries, or moving tasks to terminal statuses

Use `backlog <command> --help` before running unfamiliar commands. Help shows options, fields, and examples.

Do not edit Backlog task, draft, document, decision, or milestone markdown files directly. Use the `backlog` CLI so metadata, relationships, and history stay consistent.

</CRITICAL_INSTRUCTION>
<!-- BACKLOG.MD GUIDELINES END -->
