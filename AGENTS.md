<!-- OPENSPEC:START -->
# OpenSpec Instructions

These instructions are for AI assistants working in this project.

Always open `@/openspec/AGENTS.md` when the request:
- Mentions planning or proposals (words like proposal, spec, change, plan)
- Introduces new capabilities, breaking changes, architecture shifts, or big performance/security work
- Sounds ambiguous and you need the authoritative spec before coding

Use `@/openspec/AGENTS.md` to learn:
- How to create and apply change proposals
- Spec format and conventions
- Project structure and guidelines

Keep this managed block so 'openspec update' can refresh the instructions.

<!-- OPENSPEC:END -->

# Agent Instructions

Track durable work with `br`, never `bd`. See [tracker setup](docs/tracker-setup.md)
for a new clone, missing DB or sync worktree. Select ready work with `bv -robot-next`
(never interactive `bv`); translate suggested `bd` commands to `br`. Use `br show`
before claiming, and flush issue changes separately before Git publication.

## Core Dependencies

These dependencies are considered core and can be used freely:
- proptest (do not expose proptest types in the public API)
- rmcp

## Schema/Type Integrity

- Never override schemas or types for tests. If a test needs different behavior, report it as a problem to fix in the implementation and notify the user instead of mutating schemas/types.

## Landing the Plane (Session Completion)

**When ending a work session**, you MUST complete ALL steps below. Work is NOT complete until `git push` succeeds.

**Quality requirement:** Ensure tests pass before committing and pushing; Rust coverage must be 100% before pushing.
Note: `if let` constructs often confuse coverage reports because you need a test that exercises the non-match case too.
Types and tests must always respect the Galahad principle (see `skills/galahad/SKILL.md`).

**MANDATORY WORKFLOW:**

1. **File issues for remaining work** - Create issues for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **PUSH TO REMOTE** - This is MANDATORY:
   ```bash
   git pull --rebase
   br sync --import-only
   br sync --flush-only
   git add .beads/issues.jsonl  # if issues changed
   git commit -m "Update issues"  # if issues changed
   git push
   git status  # MUST show "up to date with origin"
   ```
5. **Clean up** - Clear stashes, prune remote branches
6. **Verify** - All changes committed AND pushed
7. **Hand off** - Provide context for next session

**CRITICAL RULES:**
- Work is NOT complete until `git push` succeeds
- NEVER stop before pushing - that leaves work stranded locally
- NEVER say "ready to push when you are" - YOU must push
- If push fails, resolve and retry until it succeeds
- NEVER use `git commit --no-verify`; pre-commit hooks must run
