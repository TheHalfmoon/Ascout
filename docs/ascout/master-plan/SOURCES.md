# Reuse decisions and portfolio boundaries

**Copy first, qualify second, integrate third, improve fourth.** This is a future order of operations. The planning branch contains no copied donor implementation. Reuse includes keeping mature code in place. Every external disposition in the [ledger](source-transplant-ledger.json) is on hold.

## Evidence quality

The [inventory](source-inventory.json) retains the 99 historical records at their original observations. All 99 default heads were queried again. 28 differed. Read headAtV2 for the 13 December commit, tree, date, archive flag and license signal. Never attach an older sample to a newer SHA. The 43 additional repositories each have a pinned source sample, 40 have a sampled manifest and 42 have a sampled notice or license file. Targeted reads record their own commit and blob identities. A failed path lookup is explicitly retained. General sampling favors plausible entry points and sometimes lands on a helper or documentation file. Test paths are leads, not test results.

The original four truncated trees and the additional truncated JetBrains/kotlin listing are incomplete. A recent push is not maintenance assurance. Archived signals include google/oss-fuzz-gen, meta/pyre-check and RooCodeInc/Roo-Code. Do not make an archived project a mandatory runtime. The V1 sample counted 94 source blobs and 80 manifests. These counts cannot be added to targeted reads as though all were unique or complete.

### Preferred sources and rejection conditions

| Concern | Inspected surface and choice | Why keep it bounded |
|---|---|---|
| Review | Alibaba cmd/opencodereview/main.go, PR-Agent pr_agent/commands/pr_reviewer.py, Kodus apps/cli/src/cli.ts, OpenQodex packages/core/src/diff-index.ts | Compare context, range and output accounting. Local review remains authoritative. Current PR-Agent metadata points to The-PR-Agent/pr-agent with an MIT signal. Do not inherit an older Apache label. Kodus has no simple license determination here. |
| Review publishing | reviewdog/reviewdog.go, Danger CI providers | Compare diagnostic grouping and filtering against GitHub projection. Never discard a finding simply because it lacks an inline target. |
| Typed intelligence | TS6, official scip.proto, scip-typescript src/main.ts and src/main.test.ts, Pyright importResolver.ts, scip-go, scip-java, scip-python, scip-clang and scip-ruby | Compare actual language and producer versions. Some repositories redirected to scip-code. Never infer wire support from project branding. |
| Search and graph | Zoekt index/builder.go and query/query.go, Fraunhofer CPG TranslationManager.kt and TS parser | Use snapshot-bound retrieval and analysis comparisons. A text index cannot close a semantic predicate. |
| API and tests | OpenAPI diff CLI, AJV compilation, pytest src/_pytest/main.py, JUnit launcher, GoogleTest, Stryker packages/core/src/stryker.ts | Prefer runner adapters with original semantics. No bundled JVM or interpreter. Confirm compatibility per runner and lock. |
| Device and browser | AndroidJUnitRunner.java, WebDriverAgent session commands, swift-corelibs XCTestCase.swift, Playwright testRunner.ts, BrowserOS agent entry | Separate test discovery, mobile automation and platform rights. BrowserOS shows AGPL terms. Study only pending legal review. |
| Reliability | Shopify/toxiproxy proxy.go, py-spy, speedscope, Delve, Pyroscope and Google Benchmark | Compare local recovery and profiling on approved fixtures. No background monitoring or default profiling. |
| Isolation and artifacts | bubblewrap.c, Codex linux-sandbox library, nsjail, DSSE protocol, in-toto statement, SARIF SDK, OSS Rebuild | Prefer platform controls and standard interchange. Verify license terms per binary, runtime, schema and generated artifact. No worker owns admission. |

Use the source field, exact path and revision to form a permalink on GitHub. Before **any** future copying, establish immutable source and scope, preservation permissions, exceptions and full dependency graph including generated bindings, transitive packages, optional features, binaries and fixture licenses. Acquire the complete authorized closure in isolation. Preserve original tests, documentation and protocol examples. Record the unmodified baseline before adapting names. Use Ascout for product-facing labels only. Preserve namespaces on the wire, upstream identity in evidence, licenses, notices, marks under applicable terms and the transformation manifest. Require an independent comparison of outputs and error states. Retain the previous adapter until rollback has been demonstrated.

The only new conditional schema copy proposed is the complete official **scip.proto**, blob 9ae8c9633492d34f9fe4894b414c606c150fcbfc, to vendor/scip/scip.proto under the ledger's SCIP pin. Prefer consuming an existing compatible binding if it proves equivalent and smaller. Include the license, required notices, pinned generator and toolchain, upstream conformance material and compatibility fixtures. Hold until those obligations are complete. No selected donor currently warrants a complete application transplant.

## Existing intake

* **Artemis** remains at 371aa6df56880643da57b30da936e9812fb0ec66, subtree 697c3fe48b51b8453938989f383b4a8471a4f5a1 with 796 blobs. The [existing comparison](artemis-delta.json) to 351ca8422f7b5b54e80a9c1ce03a222e02415b6b counted 53 additions, 32 removals, 172 changed paths. That comparison head remains current in this read. Retain all imported bytes, review lock, privacy, third-party and platform deltas before repinning. Fifteen related Ascout modules do not prove live device support.
* **Vercel** vendor files are license, notice and provenance. Executable adaptation remains in src/assurance/workflow/durable-harness.ts. Preserve unresolved-effect reconciliation. The API comparison of ea8aa4060cf4fb8cd39737ce8ab21c4e0f40c741 to 24a8871c99dc98ab318c770cf0ef6ea83af1e7f1 reports ten commits ahead and 54 listed files. Keep the existing vocabulary. No extra durable platform.
* **Alibaba OCR** retains adapter pin 5f8e5ab328e1449ba4d5f14d2a7542117543d753. The comparison to d924178d2637413fbf924d138922a59a778c2c5a reports 202 commits ahead and a capped listing of 300 files including ACP and platform signal tests. Treat protocol, cancellation and update behavior as needing parity. Do not upgrade by head freshness.
* **ARES** stays blocked under #419. Historical authenticated HTTP 404 establishes neither nonexistence nor permission. No substitute. Keep the Gitleaks profile and existing workflow characterization pins unchanged.

## Portfolio reconciliation

Four previously configured credential labels yielded the same set of 88 accessible names. All 83 resolvable historical revisions matched on refresh. The five others stay unresolved. For 81 entries the additional research read at least one selected document or source file. This is a different measure from the historical 61 implementation samples. Neither establishes ownership. The [redacted index](portfolio-repositories.json) preserves row order and depth without private repository names. Private records and names stay in the pre-existing local supplement. Do not export source, user data, staff records or privileged tool configuration across projects.

| Responsibility | Input to Ascout | Boundary |
|---|---|---|
| Organizational work assignment | Objective, allowed changes, required outcomes and recipient scope | Bostan can assign and report. Administrative status never certifies software. |
| Engineering execution | Candidate patch, exact source, declared effects, tests and rollback | Zain owns changes and tool approvals. Independent evidence is required even if the implementer used the same test command. |
| Repository intelligence | Versioned graph facts, resolution witnesses and missing coverage | Syag supplies retrieval and candidates. Ascout independently verifies exclusions. |
| Defensive intelligence | Bounded observations and provider coverage | Sentrdel cannot grant permissions or verify a receipt. |
| Specifications and change discipline | Packet IDs, acceptance predicates, proof paths and change constraints | SpecGrain supplies obligations. Diffcipline supplies scope comparisons. Neither supplies the decision. |
| Harness inventory | Declared configuration and presence only | Declared, loaded, invoked and effective tools are distinct. No implicit execution. |
| Research, memory and operations | Dated references, retention metadata, governed run output and operational samples | Only explicitly approved data crosses the boundary. No shared credential or global evidence store. |

The latest local Zain delivery record inspected anchors T3 application ownership at the separate local planning baseline. Preserve routing, permission and cancellation in that system. The proposed Rust intelligence route must produce the same bounded handoff as any other provider. Do not transfer its permission to Ascout or claim the optional route is qualified.

The local Syag plan extends a different base from the remote source pin 47d5d2aaaaeb7b3499f943b43ff82188ddcca7fe. Keep the Graphify lineage and dual notices. The source documents a simplified JSON skeleton in syag/scip_ingest.py. The plan calls for a separate official wire selector. Its resolution helpers offer useful workspace, baseUrl and alias comparisons. The existing NetworkX path, planned SQLite projection, Zoekt retrieval and optional Rust acceleration serve different purposes. Adopt only one provider for each measured need. No duplicate watchers or semantic stores.

Diffcipline 1e6d14f77b95bb132b42276f10d67f1018ab5bb6 offers policy provenance and proof schema. Do not install its Action. SpecGrain 5de7d6499bb0a9e3a191fc0934399cf099d1980a offers verify_execution, authorized path matching and append-oriented checks. Consume obligations without copying its task store. Keep every other portfolio component outside the decision path unless an exact matching interface and independent qualification case exist.
