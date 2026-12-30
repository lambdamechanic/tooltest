# Local tracker setup

Install `br` (use `--no-gum` to avoid gum auto-install, which can touch system apt keyrings):
```bash
curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/beads_rust/main/install.sh?$(date +%s)" | bash -s -- --no-gum --skip-skills
```

First-time setup (fresh clone/new worktree): if `.beads/beads.db` is missing, run `br sync --import-only --db .beads/beads.db` to hydrate from `.beads/issues.jsonl`.

Beads-sync worktree setup (fresh clone or missing worktree):
```bash
git fetch origin beads-sync:beads-sync || git branch beads-sync
git worktree add --no-checkout .git/beads-worktrees/beads-sync beads-sync
git -C .git/beads-worktrees/beads-sync sparse-checkout init --cone
git -C .git/beads-worktrees/beads-sync sparse-checkout set /.beads
git -C .git/beads-worktrees/beads-sync checkout beads-sync
```

## Quick Reference

```bash
br ready                       # Find available work
br show <id>                   # View issue details
br update <id> --status in_progress  # Claim work
br close <id> --reason "..."   # Complete work
br sync --flush-only           # Export DB -> .beads/issues.jsonl (before commit)
br sync --import-only          # Import .beads/issues.jsonl -> DB (after pull)
```
