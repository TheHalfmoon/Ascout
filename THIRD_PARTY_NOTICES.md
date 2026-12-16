# Third-Party Notices

**Status:** Current direct-dependency reconciliation (2026-10-24), preserving historical T086 evidence
**Scope:** direct dependencies intentionally selected for Ascout M1, bound to the current committed manifest and lockfile.

This file records the exact direct third-party packages selected by Ascout and the evidence used to bind those selections to the committed lockfile. Exact transitive versions, registry locations, integrity digests, and license metadata are recorded in `package-lock.json` where npm provides those fields.

## Current manifest/lockfile reconciliation (2026-10-24)

- Runtime direct dependencies: **1** — `cross-spawn@7.1.2` (MIT). `playwright@1.63.0` (Apache-2.0) moved to development dependencies on 2026-11-13: no module reachable from the shipped entry points (`dist/cli.js`, `dist/github/publish-cli.js`) loads it, so installing the release no longer downloads it. It returns to runtime dependencies when a browser engine ships.
- Direct development dependencies: **7** — `@types/node`, `@vitest/coverage-v8`, `jest`, `playwright`, `typescript`, `vite`, `vitest` at the versions listed below.
- The current eight direct dependencies are represented in the notice ledger below. `playwright-core@1.63.0` is a transitive package of `playwright`, not a direct dependency.
- Development-only override (2026-11-13): inside Jest's `glob@10.5.0`, `minimatch` is pinned to `11.0.3` (ISC), with its dependencies `brace-expansion@5.0.12` (MIT) and `@isaacs/nonrecursive-glob-match@1.0.3` (BlueOak-1.0.0), each at least two weeks old, to fix GHSA-g3hv-75wg-m249 (minimatch below 11.0.1). Nothing in the shipped package depends on them.
- The exact current npm graph and integrity records are committed in `package-lock.json`. This reconciliation does not imply a new npm release, a security audit, or any change to historical T086 evidence.
- Task022 updates existing development pins to `vite@6.4.5`, `vitest@4.1.12` and `@vitest/coverage-v8@4.1.12`, their existing Vitest closure, and transitive `source-map-js@1.2.2` (BSD-3-Clause). The graph retains417 entries; all unrelated resolutions and runtime pins remain unchanged. Exact registry metadata binds the changed tarballs and integrity values below. Current qualification and provenance limitations are recorded separately; historical generation-time results remain scoped to their original graph.

## External tools Ascout runs but does not distribute

Ascout does not bundle, download, or redistribute these tools. A user or CI job supplies the executable, and Ascout refuses any copy whose digest does not match the pin.

### Gitleaks 8.30.1

- **Use:** `ascout security` runs it through the bounded execution broker, from the path in `ASCOUT_GITLEAKS_PATH`.
- **License:** MIT — <https://github.com/gitleaks/gitleaks/blob/master/LICENSE>
- **Source:** tag `v8.30.1` at commit `83d9cd684c87d95d656c1458ef04895a7f1cbd8e` — <https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1>
- **Pinned release archives (SHA-256):**
  - `gitleaks_8.30.1_linux_x64.tar.gz` — `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`
  - `gitleaks_8.30.1_darwin_arm64.tar.gz` — `b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5`
  - `gitleaks_8.30.1_windows_x64.zip` — `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e`
- The pins live in `src/assurance/engines/gitleaks-profile.ts`; `tests/third-party-notices.test.ts` checks this entry against them.

## Historical T086 candidate binding (2026-08; preserved)

T086 revalidated this ledger against canonical `main` at `a9bae09a71b4ff92097182a8d97f5ff6a0511603`.

- `package.json` blob: `e5d99fcd1bb87fa3adec2629d949bde933000bf7`
- `package-lock.json` blob: `e51f0bddb953235c1a391718eabfab5a6c680832`
- Product runtime dependency count: 1 (`cross-spawn@7.0.6`)
- Direct development dependency count: 6 (`@types/node`, `@vitest/coverage-v8`, `jest`, `typescript`, `vite`, `vitest`)
- Direct manifest/lockfile reconciliation: complete; no direct dependency is omitted from this notice ledger.

The committed npm lockfile is the canonical machine-readable graph for this candidate. The T086 review does not upgrade dependencies, regenerate the lockfile, alter package identity, publish to npm, or claim that a point-in-time security audit is permanent.

## Lock generation evidence

- Evidence branch: `evidence/t003-lockgen-2026-08-22` (the date component is the Asia/Riyadh local date; the corresponding GitHub Actions timestamps are on 2026-08-21 UTC).
- Evidence commit containing the generated lockfile: `81e2850e06a097abed5a7566aded39fceb330800`
- Original generated `package-lock.json` blob: `751fdf89c10d26a1875844626ad6c336b28d051b`
- GitHub Actions generation run: `32535056565`
- Runner OS: Ubuntu 24.04
- Node: `22.0.0`
- npm resolver: `10.9.4`
- Generation command: `npm install --package-lock-only --ignore-scripts --audit=false --fund=false`
- Reproduction check: `npm ci --ignore-scripts --audit=false --fund=false` — PASS
- Exact direct-resolution check — PASS
- `npm ls --all` — exited successfully; its tree truthfully reports platform-, peer-, and engine-inapplicable optional dependencies as `UNMET OPTIONAL DEPENDENCY` rather than treating them as required install failures.
- Tool execution on Node 22.0.0: TypeScript `6.0.3`, Vite `6.4.3`, Vitest `4.1.10` — PASS
- Generation-time security check: `npm audit --package-lock-only --audit-level=high` reported `found 0 vulnerabilities`.

### Node 22.0.0 engine-strict verification

A follow-up evidence run `32535678363` used the same package manifest and unchanged lockfile blob on Node `22.0.0` with npm `10.9.4` and added an engine-strict installation gate:

- `npm ci --engine-strict --ignore-scripts --audit=false --fund=false` — PASS
- `@napi-rs/lzma-linux-x64-gnu@1.5.1`, an optional dependency of `rollup@4.62.5` whose own engine range starts at Node 22.20, was omitted by npm on Node 22.0.0 as an inapplicable optional dependency.
- The workflow asserted that this optional package was absent after the engine-strict install.
- Vite `6.4.3` executed on Node `22.0.0` after that install — PASS.
- Vitest `4.1.10` executed on Node `22.0.0` after that install — PASS.
- The follow-up audit again reported `found 0 vulnerabilities` for the resolved lockfile graph.

The stricter engine range of an omitted optional package therefore does not redefine Ascout's Node `>=22` support floor. The evidence above is deliberately scoped to the tested Ubuntu x64 environment and does not claim an untested platform result.

Security/audit results are evidence for the specific resolved graph at the cited runs; they are not permanent security claims.

## T086 license/provenance reconciliation

The historical T086 candidate contained seven direct packages at its then-locked versions. The current manifest contains eight direct packages, all listed below including Playwright 1.63.0. The current direct set contains Apache-2.0 and MIT licenses only. No direct copyleft, source-available, non-commercial, field-of-use, database, or data-license restriction was identified in the manifest/lockfile evidence reviewed for T086.

This conclusion is scoped to the exact direct package versions below. Transitive packages remain separately represented by the committed lockfile and may use other permissive SPDX licenses. A future dependency/version change requires a fresh provenance/license reconciliation before release claims are updated.

## Direct dependencies

### `cross-spawn` 7.1.2

- Role: product runtime dependency
- License: MIT
- Upstream: `moxystudio/node-cross-spawn`, tag `v7.1.2`
- Registry tarball: `https://registry.npmjs.org/cross-spawn/-/cross-spawn-7.1.2.tgz`
- SRI: `sha512-8BPK2r+sKWC8sDinRwLwrFMq2lXTBBwzYYEB9LiCznfMurOi4FOvQflq3XOLGG+HPdMSVpe+k/s96+AtDEOgPg==`

### `playwright` 1.63.0

- Role: product runtime dependency for qualified browser-testing capabilities.
- License: Apache-2.0
- Upstream: `microsoft/playwright`, tag `v1.63.0`
- Registry tarball: `https://registry.npmjs.org/playwright/-/playwright-1.63.0.tgz`
- SRI: `sha512-+7ziBLidS4NaNCdt57SUDT+wYmmd5fmiQejUic/kb+YsYSCPyOOE9sebzMjNmQrsnNpDJqd4WHvV/8lfKfUDUg==`
- Transitive package: `playwright-core@1.63.0` (Apache-2.0), registry tarball `https://registry.npmjs.org/playwright-core/-/playwright-core-1.63.0.tgz`, SRI `sha512-rYCsBF/M5HjUch52bbtVONEFjv6Xu8sm8h72dNlR5bzIE1fvC/bxgspzkjSfU+MweEMmPM8KJebG6nnyxo5mCg==`
- This notice records package rights and lockfile binding; it does not assert that browser binaries are included in Ascout's distributable package.

### `@types/node` 22.20.1

- Role: development-only Node.js type declarations aligned to the Node 22 support floor
- License: MIT
- Upstream: `DefinitelyTyped/DefinitelyTyped`, package path `types/node`
- Registry tarball: `https://registry.npmjs.org/@types/node/-/node-22.20.1.tgz`
- SRI: `sha512-EANqOCF9QFyra+4pfxUcX9STKJpCLjMbObVzljIJomAWSnuSIEAvyzEU53GaajbXJEgdh0iEcPL+DGvpUd4k1Q==`

### `@vitest/coverage-v8` 4.1.12

- Role: development-only V8 coverage provider used by the Vitest integration and changed-code exercise tests
- License: MIT
- Upstream: `vitest-dev/vitest`, tag `v4.1.12`, package path `packages/coverage-v8`
- Registry tarball: `https://registry.npmjs.org/@vitest/coverage-v8/-/coverage-v8-4.1.12.tgz`
- SRI: `sha512-6S7/iVknKglLAxMFxQGNppBI0iqJS2NgM6FBxavitj7KaDq/vywOWGf6dGu7F2L1Qy0G6S3uTp7aGshHrzK8JA==`

### `jest` 30.4.2

- Role: development-only Jest runner used to qualify Ascout's supported Jest integration
- License: MIT
- Upstream: `jestjs/jest`, tag `v30.4.2`
- Registry tarball: `https://registry.npmjs.org/jest/-/jest-30.4.2.tgz`
- SRI: `sha512-Yi1jqNC/Oq0N4hBgNH/YvBpP1P57QqundgytzYqy3yqAa7NZPNjSoi4SGbRAXDMdBzNE6xBCi5U7RgfrvMEUVQ==`

### `typescript` 6.0.3

- Role: development-only compiler/typechecker
- License: Apache-2.0
- Upstream: `microsoft/TypeScript`, tag `v6.0.3`
- Registry tarball: `https://registry.npmjs.org/typescript/-/typescript-6.0.3.tgz`
- SRI: `sha512-y2TvuxSZPDyQakkFRPZHKFm+KKVqIisdg9/CZwm9ftvKXLP8NRWj38/ODjNbr43SsoXqNuAisEf1GdCxqWcdBw==`

### `vite` 6.4.5

- Role: development-only peer/runtime substrate selected for Vitest while preserving the Ascout Node `>=22` floor
- License: MIT
- Upstream: `vitejs/vite`, tag `v6.4.5`, package path `packages/vite`
- Registry tarball: `https://registry.npmjs.org/vite/-/vite-6.4.5.tgz`
- SRI: `sha512-4enwjFfi4IwtEh0w+jPzpLVOFQiPHmmzPxcHXQOyEur47o6u0jE573DmGpjA+7irXoMLYRZD5ZaFUEneS3abPg==`

### `vitest` 4.1.12

- Role: development-only test runner
- License: MIT
- Upstream: `vitest-dev/vitest`, tag `v4.1.12`, package path `packages/vitest`
- Registry tarball: `https://registry.npmjs.org/vitest/-/vitest-4.1.12.tgz`
- SRI: `sha512-5eWdz2yb3ajxWF3C8C4TjkXl7FGm3n2E/VlazALrQHzK7nYMSGFnCZto0bbPNl77AwkOZVLk0YnBAejUu0NiWA==`

## Transitive dependencies

`package-lock.json` is the canonical machine-readable record for the exact resolved transitive graph used by this revision, including registry `resolved` URLs, SRI `integrity` values, and license metadata where npm records it. Optional entries can legitimately remain recorded even when npm omits them on a particular platform or Node version.

The T086 review does not treat process isolation, development-only status, or npm registry availability as a substitute for license terms. It also does not assume that a permissive direct package makes every possible future bundled artifact attribution-free. The T082 package-content gate proves the current Ascout tarball surface separately; any future bundling/vendor change must re-evaluate redistribution and notice obligations.

This file does not replace any third-party license text or attribution that a future packaged distribution is legally required to carry.

## Donor snapshot — google/artemis (ARTEMIS A0)

- Upstream: `https://github.com/google/artemis`
- Pinned commit: `371aa6df56880643da57b30da936e9812fb0ec66`
- Pinned tree: `697c3fe48b51b8453938989f383b4a8471a4f5a1`
- License: Apache-2.0
- Ascout paths: `vendor/google-artemis/**` plus separately reviewed adapters
- Use type: copied + adapted, Class C provenance
- Snapshot content: complete repository snapshot at the exact commit (796 blob paths)
- Notice preservation: donor LICENSE, copyright headers, and notice material preserved inside the immutable snapshot; no modifications inside the snapshot
- Runtime authority: none granted by source presence; activation requires separate phased authorization and qualification
- Provenance record: `docs/mobile/artemis-a0-provenance.json`

## Donor snapshot — google/artemis (ARTEMIS A13 release admission)

- Upstream: `https://github.com/google/artemis`
- Pinned commit: `371aa6df56880643da57b30da936e9812fb0ec66`
- Pinned tree: `697c3fe48b51b8453938989f383b4a8471a4f5a1`
- License: Apache-2.0
- Release scope: contract, adapter, evidence, and documentation layers under `vendor/google-artemis/**`, `src/assurance/engines/mobile-artemis/**`, `python/ascout_mobile_bridge/**`, `schemas/mobile-artemis/**`, `docs/mobile/**`
- Phases admitted: ARTEMIS-A0 through ARTEMIS-A12 closed canonically; A13 gates recorded in `docs/mobile/artemis-a13-release.md`
- Donor telemetry: off by default; no telemetry destination admitted
- Runtime authority: none granted by source presence or by release admission
- Provenance record: `docs/mobile/artemis-a0-provenance.json`
## Donor characterization — TheHalfMoon/Sentrdel (UA-P06)

- Upstream: `https://github.com/TheHalfMoon/Sentrdel` (same GitHub owner account as Ascout; this entry makes no statement about legal copyright ownership)
- Pinned commit: `f5747319a50831ef7cee983d253c0ca5503c9a64` ("Merge PR #333: make Sentrdel developer-first and adoption-ready", 2026-09-16)
- Pinned tree: `0d70de477fa403a416a8cff5576498e4c59a1689`
- License: Apache-2.0 (root `LICENSE`, blob `45d3d38717ab6e5fd41a53a9b14184d0e93f1007`); no nested license file in the selected paths
- Notice material: none at the pin (no `NOTICE` file; selected source files carry no copyright headers), so no notice text is carried
- Use type: reference-only characterization (`SENTRDEL_INTEGRATION_MODES = ["REFERENCE_ONLY"]`). Ascout re-expresses observed rule identifiers, capability semantics, and path classifications in its own TypeScript; no Sentrdel source files are copied or vendored
- Ascout paths: `src/assurance/security/sentrdel-*.ts` and their tests
- Repository visibility: recorded as public at pin time; private as of 2026-10-10, so third parties may be unable to inspect the pinned source
- Runtime authority: none; Sentrdel output enters only through the external-engine adapter boundary as observations, never as Ascout assurance
- Provenance record: `src/assurance/security/sentrdel-source-pin.ts` (`provenance:sentrdel-pin-f5747319a50831ef7cee983d253c0ca5503c9a64`)
