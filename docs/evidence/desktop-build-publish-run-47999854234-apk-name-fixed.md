# Desktop Build publish fix: nightly Android APK rename (run 47999854234)

- Date: 2026-12-08
- Repo: cuihairu/persona
- Failing run: [Desktop Build `47999854234`](https://github.com/cuihairu/persona/actions/runs/47999854234) (schedule, branch main @ `07392c1`)
- Failing job: `publish` (job id `147268178743`)
- Fixed by commit: `f1b8122` (`fix: rename nightly android apk asset correctly`)
- Verification run: [Desktop Build `48010256230`](https://github.com/cuihairu/persona/actions/runs/48010256230) (`workflow_dispatch`, `upload=true`, branch main @ `f1b8122`) — all 14 jobs `success`, including `publish`.

## Symptom

The scheduled Desktop Build run failed with `publish` as the only red job. All
13 build jobs were green (`staleness gate`, `android (aarch64 APK)`,
`openwrt ipk`, `browser extension (chromium zip)`, `relay binary` x4,
`cli binary (windows-x64)`, `build linux/windows/macos`). The failure was in
`publish`, at its very first step:

```
if [ -f dist/app-release.apk ]; then ... else echo "::error::android APK missing from downloaded artifacts"; exit 1
##[error]android APK missing from downloaded artifacts
##[error]Process completed with exit code 1
```

The `android (aarch64 APK)` job itself succeeded (`android-apk-arm64`,
8 684 701 bytes uploaded; the upload step carries `if-no-files-found: error`),
so the artifact existed. The rename step simply looked for the wrong name.

## Root cause

`c656f0b` (`fix(mobile): secure Android autofill and connect HarmonyOS vault`)
switched the gradle build type from `release` to `nightly`
(`./gradlew :app:assembleNightly`; `build.gradle.kts`
`create("nightly") { initWith(getByName("release")) }`). The upload path
followed:

```
mobile/android/app/build/outputs/apk/nightly/app-nightly.apk   (was .../apk/release/app-release.apk)
```

The `publish` download step uses `actions/download-artifact` with
`merge-multiple: true`, which flattens every artifact into `dist/`, so the APK
lands as `dist/app-nightly.apk`. The publish rename step, however, still looked
for `dist/app-release.apk` (a leftover from `c5dfd44`, before the build type
existed) — both the `[ -f ]` test and the `mv` source. `dist/app-release.apk`
never existed → the step took the `else` branch and exited 1 → every later
rename/CRX/SHA256/upload step was skipped.

Last green nightly before the regression: `47459001831` @ `bb1f74b` (2026-12-05),
where producer and consumer were both `app-release.apk`. `c656f0b` changed only
the producer side.

## Fix

`.github/workflows/desktop-build.yml`, "Rename Android APK (match desktop asset
naming)" step — both references renamed to track the gradle `nightly` build
type:

```diff
-          if [ -f dist/app-release.apk ]; then
+          if [ -f dist/app-nightly.apk ]; then
             version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
-            mv dist/app-release.apk "dist/Persona_${version}_arm64.apk"
+            mv dist/app-nightly.apk "dist/Persona_${version}_arm64.apk"
```

with a comment recording that the filename is bound to the gradle build type and
that both lines move together if the variant is ever renamed.

All other rename steps (extension zip, CRX3, OpenWrt ipks, relay tarballs, CLI
archive) were audited against their artifact upload paths and are consistent —
no other consumer referenced the old APK name. `grep -rn "app-release.apk" .`
now returns nothing in workflow files.

## Verification

- Local simulation of the step script against a synthetic `dist/`:
  positive (`dist/app-nightly.apk`) renames to `Persona_<ver>_arm64.apk`;
  negative (`dist/app-release.apk`, the old name) still fails loudly with
  `android APK missing from downloaded artifacts` — the guard is intact.
- Dispatch run `48010256230` (the `publish` job only runs on
  `refs/tags/v*`, `schedule`, or `workflow_dispatch` with `upload=true`; a
  push to main does **not** trigger this workflow):

  | job                                                                          | conclusion  |
  | ---------------------------------------------------------------------------- | ----------- |
  | staleness gate                                                               | success     |
  | android (aarch64 APK)                                                        | success     |
  | build (linux) / (windows) / (macos)                                          | success     |
  | cli binary (windows-x64)                                                     | success     |
  | openwrt ipk (x86_64 musl) / (aarch64 musl)                                   | success     |
  | browser extension (chromium zip)                                             | success     |
  | relay binary x4 (aarch64-linux, x86_64-linux, aarch64-macos, x86_64-windows) | success     |
  | **publish**                                                                  | **success** |

  `publish` job `147292563545` step conclusions: every step `success`, including
  `Rename Android APK (match desktop asset naming)` (the previously failing step)
  and `Upload release assets`.

- The `nightly` release now carries the asset the old code never produced:
  `Persona_0.1.0_arm64.apk` (version `0.1.0` from `Cargo.toml`, `arm64` ABI,
  matching the gradle build type). Asset list at
  <https://github.com/cuihairu/persona/releases/tag/nightly>.

Note: this dispatch lands on the rolling `nightly` tag (prerelease), not an
official version release; no version tag was created or pushed.

## Pitfalls hit while fixing

- `gh run view --log-failed` / `gh api .../jobs/<id>/logs` intermittently
  returned `EOF` from this network; `gh api .../actions/jobs/<id> --jq
'.steps[]'` (job/step metadata) is stable and enough to localize the failing
  step, and `curl -sSL` with the auth token + `--retry` reliably pulls the full
  log when needed.
- Read the job-conclusion list **before** the log: 13 green / 1 red means the
  builds were fine and only the release step was broken — no need to audit the
  build jobs.

## Scheduled nightly re-confirmation (2026-12-09)

- `schedule`-triggered run [48223755760](https://github.com/cuihairu/persona/actions/runs/48223755760)
  on HEAD `0f71484` (created 2026-12-09T03:49:14Z) finished **all 14 jobs
  success**, including `publish` — the fix holds on the current head with no
  manual dispatch.
- The rolling `nightly` release still carries `Persona_0.1.0_arm64.apk`
  (15,295,988 bytes, state `uploaded`), refreshed together with
  `Persona_0.1.0_amd64.AppImage` / `Persona_0.1.0_amd64.deb` /
  `Persona_0.1.0_aarch64.dmg` / `Persona_0.1.0_x64-setup.exe`.
- This remains the rolling prerelease `nightly` tag; no version tag or official
  release was created.
