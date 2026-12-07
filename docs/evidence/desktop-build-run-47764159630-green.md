# Evidence: Desktop Build CI red on persona@2b92534 fixed

## Dispatched failure

- Job: j1796566235persona
- Failing run: 47587021612 @ 2b9253452948 (branch main, `Desktop Build`)
- Head failing job per dispatch: **browser extension (chromium zip)**
- All 4 failed jobs in that run: `browser extension (chromium zip)`, `build (macos)`,
  `build (windows)`, `build (linux)`

## Root cause chain (three nested gates, each masked by the previous one)

1. `pnpm-lock.yaml` duplicated mapping key (`2b925345` region) -> killed every job
   running `pnpm install --frozen-lockfile` at step 1. Fixed `a603273`.
2. Stale vite peer snapshot: importer resolved `vite@8.4.0` but the snapshot key
   still referenced `vite@8.3.8`, which did not exist in `packages`. Fixed `a67e3f3`.
3. Two new advisory overrides needed: `minimatch`/`glob`/`cross-spawn`. Fixed `99850ac`.
4. Once the lockfile was healthy enough to reach `tauri build`, the **second-layer
   stale error** surfaced: JS side `@tauri-apps/api 2.13.0` / `plugin-dialog 2.9.0`
   vs Rust side Cargo.lock pinned `tauri 2.12.1` / `plugin-dialog 2.8.1`.
   Fixed `9310686` (three-phase `cargo update --precise`, not bare `cargo update`).
5. Later, a RustSec advisory red against `serde_json 1.0.154` (RUSTSEC-2026-0649 /
   RUSTSEC-2026-0650) in the Security Audit job. Fixed `0f4a96e`.

## Verification: green run on the fix

- Run: 47764159630 @ 9310686 -> **conclusion=success**
- URL: https://github.com/cuihairu/persona/actions/runs/47764159630
- All 4 originally-failing jobs now pass:
  - `browser extension (chromium zip)` = success <- the dispatched head failing job
  - `build (macos)` = success
  - `build (windows)` = success
  - `build (linux)` = success
- Remaining 9 jobs also success (`staleness gate`, both relay binaries, openwrt ipk x2,
  android aarch64 APK, cli binary windows-x64).
- `publish [skipped]` is **by design**: desktop-build.yml:586 only publishes on tag /
  schedule triggers, never on branch runs.

## Additional dispatched run in the same chain: 47722241176 @ a603273

- Job: j1796616692persona
- Failing run: 47722241176 @ a6032738eb35 (branch main, `Desktop Build`,
  created 2026-12-07T00:24:59Z, conclusion=failure)
- Failed jobs: `build (windows)`, `browser extension (chromium zip)`,
  `build (linux)`, `build (macos)`
- Position in the root-cause chain: a603273 is **fix #1 itself** (duplicate
  mapping keys removed). The remaining reds are the second-layer stale state
  (vite snapshot / overrides / tauri alignment), all fixed later in the same
  chain by a67e3f3, 99850ac, 9310686, 0f4a96e.
- `a603273` is an ancestor of origin/main (`git merge-base --is-ancestor` OK).
- Same workflow's latest run on main: 47764159630 @ 9310686 = **success**
  (all jobs green, see above). No further fix is needed for this dispatch.

## Fix commits (all ancestors of origin/main = 7de637c)

- a603273 fix: remove duplicated mapping keys from pnpm-lock
- a67e3f3 fix: align plugin-react snapshot with resolved vite
- 99850ac fix: bump minimatch glob cross-spawn overrides for advisories
- 9310686 fix: align tauri crates with tauri js api versions
- 0f4a96e fix: bump serde_json to 1.0.157 for rustsec advisories

Evidence gathered 2026-12-07. Verified via `gh run view` (job-level conclusions) and
`git merge-base --is-ancestor` for every fix commit.
