# Triage Labels

The skills speak in terms of five canonical triage roles. This file maps those roles to the actual label strings used in this repo's issue tracker.

| Label in mattpocock/skills | Label in our tracker | Meaning                                  |
| -------------------------- | -------------------- | ---------------------------------------- |
| `needs-triage`             | `needs-triage`       | Maintainer needs to evaluate this issue  |
| `needs-info`               | `needs-info`         | Waiting on reporter for more information |
| `ready-for-agent`          | `ready-for-agent`    | Fully specified, ready for an AFK agent  |
| `ready-for-human`          | `ready-for-human`    | Requires human implementation            |
| `wontfix`                  | `wontfix`            | Will not be actioned                     |

When a skill mentions a role (e.g. "apply the AFK-ready triage label"), use the corresponding label string from this table.

## Backlog operations

- Labels are free-form on Backlog tasks. Nothing needs to be created first, and `backlog/config.yml` keeps `labels: []`.
- Set a role: `backlog task edit TASK-NN --add-label ready-for-agent`.
- Change a role: `backlog task edit TASK-NN --remove-label needs-triage --add-label ready-for-agent`.
- Find a queue: `backlog task list --labels needs-triage --plain`.
- Triage roles never change `Status`. A task stays `To Do` until someone starts it.
- Backlog documents have no labels. Keep a `Status: <role>` line at the top of a spec body (see `issue-tracker.md`).
- `wontfix`: add the label, record the reason with `--comment`, then archive the task with `backlog task archive TASK-NN`.
