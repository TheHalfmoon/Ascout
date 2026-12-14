# Test, application and release assurance

## One test lifecycle

Use the existing profile policy and broker. Each adapter declares discovery scope, execution isolation, test identity, report parser, negative controls, timeout, resource envelope and cleanup. Keep native runners for unit, integration and end-to-end work. Normalize observations while retaining raw report references.

A test is **discovered** with runner, project, file, stable case, parameters and source digest. **Selected** adds a reason and policy. **Executed** requires a start witness for that attempt. **Passed** requires a matching terminal record and coherent process result. **Failed** preserves assertion and signature. **Skipped** is a runner decision. **Blocked** records denied prerequisites. **Untestable** identifies an unavailable method. **Flaky** records divergent comparable outcomes. A missing terminal record is unresolved. A planned script, a zero-test result or a generated name cannot cover an obligation. Compare counts by identity, not display name. Keep each retry and visible omission.

### Conservative impact

Start with changed symbols, removals and old and new reverse edges. Union compiler references, package dependents, public contracts, runtime witnesses, generated consumers and configuration scopes. Prior failures and co-change rank this set. Keep src/selection.ts pre-run and post-run widening. To exclude a test require a complete discovery boundary, valid snapshots and a check independent of the relationship used to exclude it. If a boundary is uncertain, widen to its entire affected project, then the applicable workspace or paired repositories. If the suite cannot be run, report incomplete.

| Future paired case | Required observation |
|---|---|
| Change alias target without touching importer | Old and new dependencies reconsidered, compiler and graph compared |
| Move a file and leave its previous path missing | Invalidate old edges and cached misses, include former callers |
| Delete a re-export | Include consumers of public entry and contract tests |
| Regenerate a client or change schema | Bind generator, template, schema and output, widen on missing provenance |
| Change conditional exports, lock, build flags or package configuration | Re-evaluate each relevant runtime and compiler mode |
| Change a database migration, shared API or remote consumer | Include upgrade and paired contract tests. Unknown consumer revision blocks completeness |

For each proposed selection rule run the future selected set and independently discovered full applicable suite on isolated copies at the same identity. Also run the base to distinguish introduced failures. Compare failing case IDs and causes. Any missed changed failure suspends the rule for that scope, invalidates cached exclusions and requires requalification. Do not remove a discrepancy as flaky without separate evidence. A zero-failure denominator is uninformative. For 0 misses in n independent failing cases the one-sided 95% upper bound is 1 − 0.05^(1/n). At n=30 that is roughly 9.5%. A small pilot can catch failures but cannot justify a safety guarantee. Account for clustering by project.

### Effectiveness and repair

Compare Stryker for JS/TS, PIT for JVM, cargo-mutants for Rust and mutmut for Python through the existing test adapter. Prioritize changed boundary, error recovery, authorization invariant and concurrency behavior using controlled fixtures. Reject unstable baselines. A kill requires an attributable, repeatable failed assertion on a valid changed variant. A survivor completes without discrimination. Invalid, equivalent, timed out and unresolved are separate buckets. Require an independent equivalence rationale. Report all six counts, planned but unexecuted variants, and killed divided by killed plus survived. If the denominator is zero, publish unknown. Preserve the default cap of 20 and avoid selecting only easy kills.

Use Hypothesis, fast-check, proptest or QuickCheck for invariants, serialization round trips, state machines and idempotency. Preserve generator version, seed, shrink history, permitted minimized input and replay environment. Compare schemas with OpenAPI diff and AJV, provider and consumer versions with Pact, and schema-based cases with Schemathesis. Keep RESTler at research status. Use synthetic local services only. Assert typed errors, retry cardinality, database state, rollback, permitted role and stable event order. Concurrency tests need controlled schedules plus repeated independent trials. Keep input digests instead of private payloads in shared output.

The G fix validator supplies four mechanical checks. Preserve **exact hunk application, deterministic recheck for resolution and new findings, optional typecheck/build callback, optional impacted-test callback**. Missing optional callbacks may leave a proposal useful. They do not satisfy mandatory build or test obligations. Require method and artifact evidence beyond callback booleans.

Freeze the defect predicate, authorized diff, test and policy bytes before review. Apply the same independently approved test overlay to three disposable copies. Require the original to fail for the intended reason, the candidate to pass and the reverted candidate to fail for that same reason. Restore the product hunk while keeping the regression overlay. If inverse application changes unrelated inputs, invalidate the comparison. Reject removed assertions, changed test selection, weakened config, altered oracle or out-of-scope edits. Require widened checks, independent review and rollback. A verified proposal binds its patch digest. Applying it remains a separately authorized action for the engineering owner.

## Security and supply chain

Retain trusted-local admission. A06 governs the optional Sentrdel adapter. Start from a bounded observation bundle with producer pin, schema, subject, coverage, rule, applicable language, evidence authority and limitations. Preserve ASEL identity and denied, unavailable and unknown outcomes. Reject a bundle that broadens trust. The Rust verification crate reserves execution. No imported global PASS, policy override, automatic hooks, shared verdict database or unapproved subprocess. Compare labeled supported and unsupported examples before admitting any optional worker.

| Obligation family | Evidence boundary | Proposed comparison |
|---|---|---|
| Injection, unsafe serialization and outbound request policy | Typed input and approved boundary contract with scoped data-flow evidence | Existing structural and flow observations against qualified compiler or static adapters |
| Authentication, authorization, tenant separation and business logic | Explicit role, object and policy invariants with independent outcome evidence | Sentrdel coverage against labeled owner-approved fixtures |
| Filesystem, path safety, concurrency and configuration | Platform-specific policy, configuration identity and native controls | Existing broker records and permitted control twins |
| Secrets, privacy and cryptographic policy | Redacted synthetic markers, approved configuration and rule applicability | Gitleaks and policy fixtures, no secret values in artifacts |
| Dependencies, containers, CI and installation | Lock, resolved supplier, script inventory, workflow permissions, generated inputs and deployed digest | Syft or Trivy inventory, OSV or Grype observations, Checkov and Scorecard scope |

Use Semgrep, Opengrep, CodeQL, Infer and Joern only under separately verified tool, library and ruleset permissions. Preserve actual scope and severity rationale. An advisory match is a risk observation. Keep installed, referenced, loaded, observed and potentially reachable as separate evidence facets, each unknown where appropriate. A package may be installed in multiple versions. Key by ecosystem, normalized name, version, origin, integrity and target. Separate direct, transitive, dev, optional, generated and runtime edges. Reconcile lock against built artifact and installation. Match local advisories by source, digest, issued and acquired times, permitted age and affected versions. Missing, stale or unsupported data prevents a clean result. Preserve license exceptions separately from safety. Never infer exploitability from package presence.

### Execution boundary

Keep the current broker and OS wrappers. Compare bubblewrap, macOS sandbox-exec availability, Windows AppContainer, Codex process isolation and OpenShell as implementation references. No wrapper is universal. For every claimed OS, require an isolated permitted control and expected denial for filesystem scope, temporary storage, symlinks or reparse points, network, inherited handles, descendants, environment and credential isolation, resource limits and cleanup. Include Git configuration, hooks and package script behavior in the trusted fixture plan. Check resource identity at use time. Reject requests for unapproved effects. Failure to establish requested isolation stops execution. Clean environment is a distinct capability. Preserve synthetic-only control data, redact traces and isolate cache writes by repository and trust. Neither this design nor future containment qualification grants untrusted repository admission.

## Application scenarios

| Lane | Scenario and acceptance | False success to exclude |
|---|---|---|
| Browser W | Use the existing Playwright adapter. Bind build, origin, isolated synthetic account, browser build, viewport and permissions. Assert startup, login, form validation, navigation, API result, persistence after reload, downloads, console, offline error and recovery. | A navigation or screenshot without the intended durable state |
| Mobile X | Bind app hash, OS, device class, runner and granted permissions. Check installation, launch, navigation, permission denial, orientation, background and resume, notifications, offline, crash recovery, upgrade and uninstall. | Emulator pass credited to physical Android, or simulator pass credited to physical iOS |
| Runtime Y | Bind process start identity and ownership tree to build, environment, scenario and storage. Observe readiness then an actual write, queue drain, retry, connection recovery, restart persistence and graceful shutdown. | A green health endpoint alongside lost work, duplicated side effects or an orphan |
| Performance P | Freeze workload, fixture, warm-up, concurrency and resource class. Compare cold launch, throughput, p50/p95 request time, CPU, RSS, disk, network, browser responsiveness and resource growth. | Mixing synthetic and production observations, dropped failures or inequivalent work |
| Accessibility W/X/J | Combine semantic assertions and axe-core or Lighthouse with keyboard-only journeys, visible focus, names, contrast, focus recovery, error announcements, reduced motion and Arabic RTL. | Automated audit claimed as human or native screen-reader acceptance |

Use isolated browser storage. Mask sensitive regions before artifact retention. Compare visuals only with pinned viewport, fonts, scale, animation policy and approved baselines. Track navigation, network, assertions and cleanup separately. Selenium, Puppeteer and BrowserOS are comparison candidates. Do not duplicate Orcel's control plane.

Retain the 796-blob Artemis snapshot. Distinguish Android instrumentation from Maestro flow descriptions and Appium automation. For iOS review XCUIAutomation and its WebDriverAgent interface independently. Swift corelibs XCTest is evidence of test-case infrastructure, not proof of iOS UI support. Define separate virtual and physical release cells, each requiring owner consent and cleanup. No device was activated.

Montral observations can explain service health. Ascout independently decides qualification. Use local OpenTelemetry spans and counters with sensitive fields removed. Compare k6 and Locust only on explicitly isolated workloads. Keep dependency-failure simulation inside disposable fixtures. Measure resource leaks against stable warmed baselines and owned descendants. Capture failure propagation, recovery deadline and residual queue depth. A monitoring interval cannot prove a release candidate ran.

## Release decision

Freeze the required release matrix and scope before results. Record source, effective policy, build materials, reproducibility comparison, target OS and architectures, Node 22/24 where supported, SBOM, dependency status, signatures where required, package or installer digest and documentation version. Install the exact artifact on a clean target, then exercise startup, intended behavior, previous-version upgrade, interrupted migration, safe recovery, downgrade or restore and uninstall. Compare documented commands, supported environments, omissions and rollback limits against observed results.

Keep each gate independently visible under A04, A05, A06, A07, A09 and A10. Never clear a failed native cell with a benchmark, model opinion or unrelated successful CI job. A changed candidate invalidates its bound decisions. A09 review must name the actual final commit, evidence examined, severity and omissions. Preserve every review result. Any critical or high issue must be fixed or its claim withdrawn. An assessment can recommend an eligible scope only after mandatory evidence closes. Signing, tagging, publishing and actual release remain founder-reserved separate actions.
