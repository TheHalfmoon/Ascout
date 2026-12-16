# Security Amendment Proposal — `cross-spawn@7.1.2` Runtime Dependency Remediation

- **Document ID:** `SEC-AMEND-2026-12-14-CROSS-SPAWN-7.1.2`
- **Target Implementation Branch:** `feat/astra-v2-implementation` (narrowly scoped founder freeze exception granted for `package.json`, `package-lock.json`, and `tests/containment-windows-task-sandbox.test.ts` on 2026-12-16)
- **Isolated Remediation Branch:** `sec/remediate-cross-spawn-7.1.2` (`7ce0cbbb33247226efe3055623d62aaf8e48bb7b`, cherry-picked onto `feat/astra-v2-implementation` as `6043c517`)
- **Status:** **AUTHORIZED & INTEGRATED ON `feat/astra-v2-implementation` (2026-12-16)** — Founder explicit authorization: *"I approve the narrowly scoped modification of package.json and package-lock.json required to remediate the cross-spawn vulnerabilities, including integration of security commit 7ce0cbbb, subject to exact-candidate regression and security qualification. This authorization does not approve publication, release-gate promotion or merging PR #827 into main."*

---

## 1. Executive Summary & Scope of Exception

Under the active Astra V2 engineering controls, `package.json`, `package-lock.json`, `src/receipt/**`, `src/assurance/contracts/**`, and `docs/ascout/master-plan/release-gates.json` are freeze-protected on `feat/astra-v2-implementation`.

Live `npm audit --omit=dev --json` on `feat/astra-v2-implementation` (`cross-spawn@7.0.6`, 7 production packages, 418 lockfile packages total) reports **1 critical / 1 total production vulnerability** affecting the sole direct runtime dependency `cross-spawn@7.0.6`:

| GHSA ID | CVE ID | Affected Range | Severity | CWE | Title |
|---|---|---|---|---|---|
| `GHSA-ghv9-86vm-4v8m` | `CVE-2026-137199` | `>=7.0.0 <7.1.0` | Critical | `CWE-78` | Command injection on Windows when spawning batch files |
| `GHSA-m6qr-m48x-3xhh` | `CVE-2026-137198` | `>=7.0.4 <7.1.0` | High | `CWE-88` | Argument injection on Windows via backslashes before a double quote |
| `GHSA-w3gc-668g-rf8f` | `CVE-2026-137197` | `>=7.0.0 <7.1.1` | High (CVSS 8.1) | `CWE-78` | Command injection on Windows when the command is not a plain program name or path |

**Requested Narrowly Scoped Exception:**
Authorize modifying **only**:
1. `package.json` (`"cross-spawn": "7.0.6"` -> `"7.1.2"`)
2. `package-lock.json` (`node_modules/cross-spawn` resolved `https://registry.npmjs.org/cross-spawn/-/cross-spawn-7.1.2.tgz`, SRI `sha512-8BPK2r+sKWC8sDinRwLwrFMq2lXTBBwzYYEB9LiCznfMurOi4FOvQflq3XOLGG+HPdMSVpe+k/s96+AtDEOgPg==`, license `MIT`)
3. `tests/containment-windows-task-sandbox.test.ts` (aligning the `cmd.exe` assertion regex `/\/d \/s \/c /u` -> `/\/d (?:\/e:on \/v:off )?\/s \/c /u` because `cross-spawn@7.1.2` emits `/e:on /v:off`)

No changes are requested to `src/receipt/**`, `src/assurance/contracts/**`, `docs/ascout/master-plan/release-gates.json`, or any other runtime dependency.

---

## 2. Subprocess Hardening & Windows Defense-in-Depth

In addition to preparing the isolated dependency bump on `sec/remediate-cross-spawn-7.1.2`, Ascout hardens direct subprocess command construction in `src/process.ts`:
- `WINDOWS_BATCH_BREAKOUT_RE` rejects delayed-expansion variable breakouts (`![A-Za-z_][A-Za-z0-9_]*!`) and quote-adjacent batch separators while preserving literal `%TEMP%`-style tokens required by native `.cmd` shim compatibility (`tests/process-control.test.ts` & `tests/process-windows-arg-hardening.test.ts`).
- Note: Native Node/POSIX process isolation tests and Windows argument hardening pass on both `feat/astra-v2-implementation` (`cross-spawn@7.0.6`) and the isolated remediation branch (`cross-spawn@7.1.2`).

---

## 3. Isolated Verification Evidence (`sec/remediate-cross-spawn-7.1.2`)

- **Diff surface from patch `fc7c78f0bb5e0ffd1ad41ed4b57d9cf176af09ad`:** strictly 3 files (`package.json`, `package-lock.json`, `tests/containment-windows-task-sandbox.test.ts`, +6/-6 lines).
- Rebased cleanly atop unified Wave 1–5 (`39505156299f135f80f3b9f13beaac6564015109` -> `e9981b752cf7df78a5b55f1e1c07ed1f239a2cdb`), Wave 9 (`f1981dcbaaecc561973199b778f6490248f8183b` -> `5e16682fc8971afcfdc5296417e80d4fb6f183f0`, `d5557f04bd455778360f5f2ace1a58a212f5c62a` -> `e4afc7826217277d565ec723469e5b35a7b003ef`), and CI remediation (`cb95beb9ff9e7f9a19352383821d77ecfbf8c20c` -> `35bbc49e41ff6e6860010a24dad12cb86feaaf2d`, re-rebased onto the updated amendment HEAD in `sec/remediate-cross-spawn-7.1.2`).
- Verified with `npm audit --omit=dev --json` (`0` vulnerabilities across `7` production / `418` lockfile packages), `npm run typecheck`, `npm run build`, and the 4 subprocess/security suites (`tests/git-identity.test.ts`, `tests/process-control.test.ts`, `tests/process-windows-arg-hardening.test.ts`, `tests/containment-windows-task-sandbox.test.ts`) in an isolated worktree without mutating `feat/astra-v2-implementation`.

---

## 4. Development Dependency Risk Inventory (Non-Shipping)

While `npm audit --omit=dev` reports **0 production vulnerabilities** once `cross-spawn@7.1.2` is applied, full `npm audit --json` across all `418` lockfile entries (`412` dev, `7` prod) surfaces **18 dev-only advisories** (`16 moderate`, `2 high`), all isolated to the optional `jest@30.x` test-adapter dependency tree (`devDependencies` only — excluded from `npm pack` / `@thehalfmoon/ascout` tarball):

| Package Cluster | Severity | Direct / Transitive | Note |
|---|---|---|---|
| `glob` (`<=14.0.5`), `minimatch` (`7.4.0 - 11.0.7`) | High (2) | Transitive under `jest` / `babel-plugin-istanbul` / `test-exclude` | Dev-test dependency only; absent from production tarball |
| `@jest/*`, `jest` (`30.0.0-alpha.1 - 30.4.2`), `babel-jest`, `babel-plugin-istanbul`, `test-exclude` | Moderate (16) | Direct (`jest`) & transitive | Dev-test adapter qualification only; does not ship to end users |

An empty `npm audit --omit=dev` report establishes absence of known published npm advisories in production dependencies only, not total product security.

---

## 5. Governance Controls Preserved

- **R1 / Release Gates:** Human R1 sign-off and `docs/ascout/master-plan/release-gates.json` (`NO-GO`) remain unchanged; independent AI audits are never represented as human R1 sign-off. Publication, release-gate promotion, and merging PR #827 into `main` remain unauthorized.
- **Scoped Integration Control:** Explicit founder sign-off was granted on 2026-12-16 for integrating `7ce0cbbb33247226efe3055623d62aaf8e48bb7b` (`cross-spawn@7.1.2`) onto `feat/astra-v2-implementation` (`6043c517`), subject to exact-candidate regression and security qualification on the final unified commit.
