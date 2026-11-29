# Skill: curator

Default meta-skill (Hermes pattern) for keeping Spidertron's `skills/` directory and `SKILLS.md` catalog small, sharp, and useful.

## When to Invoke

- A multi-step workflow repeats across tasks and would save future agents time and errors.
- An existing skill's commands, tools, or conventions drift out of date.
- Two skills overlap enough to merge cleanly.
- A skill is obsolete or describes a one-off souvenir rather than a reusable procedure.

## Procedure

1. **Inspect existing skills:** Read `SKILLS.md` and check `skills/` to avoid duplication.
2. **Keep it class-level:** Capture reusable procedures, verification steps, and pitfalls—not single-session scratch notes (those belong in `memory/logs/` or `memory/notes/`).
3. **Create or revise:** Put each skill in `skills/<name>/SKILL.md` with any helper scripts beside it. Keep instructions concrete and CLI-first.
4. **Sync the catalog:** Update `SKILLS.md` YAML frontmatter in the same commit so the catalog always matches `skills/` accurately.
5. **Prune ruthlessly:** Remove or consolidate stale skills that no longer reduce friction.
