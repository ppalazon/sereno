# Issue tracker: Backlog.md

Issues live in [Backlog.md](https://github.com/MrLesk/Backlog.md) under `backlog/`. Long-form specs are Backlog documents under `backlog/docs/<NN>-<feature-slug>/`, managed with `backlog doc`.
The tool is pinned in `mise.toml`. Run `backlog instructions overview` before the first action in a session.

## Conventions

- One feature (effort) = one **milestone** titled `<feature-slug>` (`backlog milestone add "<feature-slug>"`; Backlog assigns the `m-N` ID) and one docs folder `backlog/docs/<NN>-<feature-slug>/`. `NN` is the next free number from `01`.
- Create each document with `backlog doc create "<title>" -p <NN>-<feature-slug> -t specification` and fill it with `backlog doc update <doc-id> --content "..."`. Backlog assigns the `doc-NN` ID and names the file `doc-NN - <Title>.md`. Never rename it. The spec is the first document; design notes, findings and risks sit beside it in the same folder.
- Each implementation ticket is one Backlog **task**, never a combined list. Create it with `backlog task create`, assign it to the milestone with `-m <feature-slug>` (the title or the `m-N` ID both work), and link the spec with `--doc` and the path `backlog doc create` printed.
- Task IDs are `TASK-NN`, zero-padded, assigned by Backlog. Do not choose them.
- Edit tasks only through the `backlog` CLI. Never edit files in `backlog/` by hand.
- `auto_commit` is off (`backlog/config.yml`). Backlog never commits; task changes go in with the normal, approved commits.

| Concept | Backlog field |
|---|---|
| Triage state | Labels from `docs/agents/triage-labels.md`. `Status` is only the work state: `To Do`, `In Progress`, `Done`. |
| What to build | Description (the why) and acceptance criteria (`--ac`, one line each) |
| Blocked by | Dependencies (`--dep TASK-NN,TASK-NN`) |
| Comments and conversation | `--comment "..." --comment-author @name` |
| Answer or outcome | Final summary (`--final-summary`, `--append-final-summary`) |

## When a skill says "publish a spec to the issue tracker"

A spec is a Backlog document, not a task.

1. Search first: `backlog search "<feature>" --plain`. Reuse the milestone and docs folder if the feature has them.
2. Create the milestone if it is missing: `backlog milestone add "<feature-slug>"`.
3. Create the document: `backlog doc create "<Feature> spec" -p <NN>-<feature-slug> -t specification`. `NN` is the next free number from `01`.
4. Fill it: `backlog doc update <doc-id> --content "$(cat <<'EOF' ... EOF)"`. Write the content with real newlines and single-quote the heredoc so backticks survive.
5. Documents have no labels, so the triage role has no Backlog field there. Keep a `Status: ready-for-agent` line at the top of the spec body instead.

## When a skill says "publish tickets to the issue tracker"

Create one task per ticket, blockers first, so each `--dep` can name a real `TASK-NN`. Use the command below.

1. Search first: `backlog search "<query>" --plain`.
2. Create the task:

   ```bash
   backlog task create "<title>" -m <feature-slug> \
     -d "<why this task exists>" \
     --ac "<testable criterion>" --ac "<testable criterion>" \
     --dep TASK-NN \
     --doc "backlog/docs/<NN>-<feature-slug>/doc-NN - <Title>.md"
   ```

3. Sub-ticket of an existing task: add `--parent TASK-NN`. Do not close or edit the parent.
4. Triage role: add it as a label with `--labels <role>`. See `docs/agents/triage-labels.md`.
5. Do not add an implementation plan. The worker writes it when they start (`backlog instructions task-execution`).
6. Single-quote any value that contains backticks.

## When a skill says "fetch the relevant ticket"

Run `backlog task view TASK-NN --plain`. The user will normally pass the ID or the number. Use `--json` for scripts.
Then read the spec it links under `Documentation:` with `backlog doc view <doc-id>`; the doc ID is in the file name (`doc-NN - <Title>.md`).
List work with `backlog task list --milestone <feature-slug> --plain`.

## When a skill says "close a ticket" or "resolve a ticket"

Read `backlog instructions task-finalization` first.

1. Run the tests and checks that prove each acceptance criterion.
2. Check the proven criteria: `backlog task edit TASK-NN --check-ac N`.
3. Record the outcome: `backlog task edit TASK-NN --final-summary "<what changed, why, how it was verified, risks>"`.
4. Set `-s Done` only after the human review the handoff rules below require.
5. Do not create or start follow-up tasks without the user's approval.

## Triage labels

The `triage` skill is installed. The five roles map to Backlog task labels in `docs/agents/triage-labels.md`. The `triage` queue is `backlog task list --labels needs-triage --plain`. Post triage comments with `--comment` on the task.

## Wayfinding operations

Used by `/wayfinder`. The **map** is a document with one **child** task per ticket.

- **Map**: a Backlog document titled `<Effort> map` (the Notes / Decisions-so-far / Fog body), created with `backlog doc create "<Effort> map" -p <NN>-<effort>`.
- **Child ticket**: a task in milestone `<effort>`, with the question in the description. The ticket type is a label: `research`, `prototype`, `grilling` or `task`.
- **Blocking**: dependencies. A ticket is unblocked when every task it depends on is `Done`.
- **Frontier**: `backlog task list --milestone <effort> --status "To Do" --ready --unassigned --sort id --plain`. First by ID wins.
- **Claim**: before any work, run `backlog task edit TASK-NN -s "In Progress" -a @<name>`.
- **Resolve**: run `backlog task edit TASK-NN --final-summary "<answer>" -s Done`, then append a context pointer (gist and link) to Decisions-so-far in the map document with `backlog doc update`.

## Agent and human handoff

- Read the guides before acting: `backlog instructions task-creation`, `task-execution`, `task-finalization`.
- Record the plan in the task (`--plan`) and wait for approval when the plan holds a material decision.
- Ask the human a question with `--comment` on the task and stop. Do not mark the task `Done` until the human has reviewed.
- The human reviews with `backlog board` (terminal) or `backlog browser` (web UI).
