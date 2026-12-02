# CI evidence: CodeQL run 46683167707 @ c00df8725cc3 — GREEN

- Reported by fleetd dispatch j1796146099persona (2026-12-03) as failing.
- Verified state: run conclusion=success, run_attempt=2 (attempt 2 re-ran only the swift leg at 2026-12-02T19:10:50Z; all 5 jobs success).
- All 5 legs green: swift (18m13s), actions, rust, python, javascript-typescript.
- Superseding runs on main all green: df5c277 (CodeQL 46922258544), 47c99b9 (CodeQL 46920279381), 335be22 (CodeQL 46891115947, CI, Docker).
- Named head c00df8725cc3 is an ancestor of origin/main (merge-base --is-ancestor confirmed).
- Only red in the window: 2b7b6e7 CodeQL 46887107117 — already fixed by subsequent commits; no code change required.
- Ruling: stale dispatch, no repair (per lessons/stale-ci-dispatch-already-fixed.md).

Run URL: https://github.com/cuihairu/persona/actions/runs/46683167707
Verified: 2026-12-03, seat persona.
