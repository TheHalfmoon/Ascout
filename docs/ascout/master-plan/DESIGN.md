# System design · one verification path

**Decision:** retain the TypeScript modular application. Move a particular workload behind a process boundary only after its purpose, cost and admission tests are clear. Keep the existing assurance kernel, verifier, scope, broker and publication boundaries.

```text
Human or agent → typed request → immutable scope + obligations
                                      ↓
                          planner and policy
                         ↙                 ↘
             graph and context           broker → optional workers
                         ↘                 ↙
                       observations + loss ledger
                                      ↓
                         verifier → receipt + CAS
                                      ↓
                 CLI, MCP, host checks and local Studio
```

| Choice | Useful when | Cost and exit condition |
|---|---|---|
| Existing TS application | Normal local verification, reporting, authority | Retain as control for every comparison |
| TS with Rust subprocess | CPU-heavy, repeatable work or crash isolation matters | Include startup, encoding, memory, cancellation and six native cells. Drop if no end-to-end benefit |
| Embedded parser | Proven small, pure, version-compatible syntax provider | Native crash and installation burden. Prefer process isolation for high-risk inputs |
| Language-specific external adapter | Compiler semantics outrank a shared heuristic | Pin toolchain and project inputs, document partial coverage and absence. Never implicitly execute a project build |

Worker descriptors must bind schema, executable and environment digests, declared effects, permitted files, deadline, cancellation, output limits and coverage semantics. Negotiate versions before executing. Reject duplicate IDs and unsolicited effects. Results are observations. No worker publishes, applies patches, writes canonical receipts or extends policy. Missing strong providers widen or mark incomplete. Always retain a lightweight offline mode.

## One graph query contract

Represent an occurrence by repository partition, revision plus tree digest, document digest, original encoding and span, compiler identity, compilation unit, symbol and role. Preserve provider-specific IDs. Cross-revision matches are explicit mappings with confidence class and justification. Store evidence for edges independently from edges themselves. A configured API boundary, compiler binding, observed call, syntax association and text hit answer different questions.

**The first discriminating case** is @app/x. The historical seven-specifier comparison on four in-memory files agreed six times. TypeScript 6.0.3 Bundler selected lib/x.ts and Ascout returned null. This motivates a compiler resolution lane. No missed production regression was demonstrated.

1. Keep src/intelligence/index-store.ts for local content identity. Capture compiler configuration including inherited configurations, project references, path maps, module mode, condition order, package metadata, workspace links, case rules, installed declarations and generated source maps. Record failed lookups as dependencies. Adding a previously missing file must invalidate a cached miss.
2. Use the **locked** TypeScript 6.0.3 compiler API through an optional read-only host. Its tag resolves to 050880ce59e30b356b686bd3144efe24f875ebc8 at src/compiler/moduleNameResolver.ts. Current microsoft/TypeScript head 9cb19ed126c7a88004cb64ef52b2ecbf26f56b42 has tsc/internal/module/resolver.go. The source transition does not establish compatible bindings. Compare it separately. The dev dependency does not become mandatory for end users.
3. Prefer compiler symbols and resolved declarations for aliases, namespaces, overload selections, re-exports, type-only imports, inheritance and interface implementations. Record declaration and runtime destinations independently. A type declaration does not prove what a deployed loader selects. Use an unresolved set for dynamic imports and an overapproximation for dispatch. Never exclude on a guessed basename.
4. Accept official SCIP only with producer, schema, indexing command, source root, revision, language and completeness metadata. Pin scip-code/scip at 7eaf79dc91175674392f54a9d82218218f1cecd5. Preserve occurrence roles, local document scope, external symbols, relationships and text-position encoding. Reject invalid ranges and unsupported major versions. Retain unknown roles as incomplete. The separate simplified JSON reader cannot supply the official format by relabeling its data.
5. Query by subject, direction, relation type, required evidence level, depth and time budget. Return ordered witnesses, unresolved reasons, excluded partitions and next cursor. A cursor expires when the snapshot changes. Preserve project and service identity on both sides of a contract. Require paired revisions for cross-repository assertions.
6. Store the provider's references and a bounded projection. If a qualified Syag index exists, consume its versioned projection instead of spawning another watcher. Use the local index when absent. SQLite may serve an optional read-only projection. Require an atomic generation switch and matching schema. Zoekt and text search prioritize candidates. They do not prove absence. Keep query results and evidence references in one cache namespace per trust partition.

### From syntax to defensible semantics

[Language matrix](language-support-matrix.json) records **proposed pilot ceilings**. Empty admitted tiers mean this review grants no new semantic qualification. Extension recognition is a discovery signal. Stages require their own bilingual positive and negative examples where syntax differs across dialects.

| Level | Evidence required before claiming that level |
|---|---|
| 1 Discovery | Enumeration with exclusions, encodings and unsupported files recorded |
| 2 Syntax | Versioned grammar and explicit recovery/error regions |
| 3 Structure | Declarations, scopes, import shapes, local structural comparisons |
| 4 Binding | Declarations and references resolved against a specific configuration |
| 5 Type | Compiler type facts with unresolved and dynamic boundaries |
| 6 Local flow | Function CFG including exceptional exits, definition and use links, branch and effect summaries |
| 7 Interprocedural | Conservative call targets and validated summaries across units with cutoff accounting |
| 8 Security | Independently qualified rule, environment and language coverage for the exact predicate. No general language-wide security badge |

Build local facts on reliable syntax and binding. Reuse compiler IR, SSA and points-to summaries where available. Annotate joins, exceptions and control dependencies. Model flows as scoped observations with rule version and limitations. Cache summaries by input, callee and environment digests. Recompute affected strongly connected components to a fixed resource limit, then mark unfinished regions unknown. Unsupported reflection, native calls, generated clients, unresolved generic dispatch or framework magic widen scope. A code property graph is a derived query view. Compare Fraunhofer CPG, Joern, CodeQL, Infer and compiler-provided facts on independently labeled semantic questions before adding any heavyweight engine. Avoid simultaneous parallel graph databases.

## Agents and organizational workflow

The handoff has three independent records. A trusted owner freezes objective, allowed changes, repository and base, acceptance predicates, environment, permissions and budget. The implementer supplies candidate digest, patch, changed paths, declared effects, proposed tests and execution references. Ascout independently binds the actual candidate, checks scope, selects required observations and returns a signed-subject-ready report without signing automatically. Reject replayed request IDs, mismatched policy or a candidate changed since measurement. Reopening a turn creates a new attempt. An agent self-report is contextual evidence only.

Bostan assigns and tracks work. Zain executes engineering turns. Ascout judges the submitted outcome. Return only status, permitted evidence references and unresolved obligations to an organizational caller. No employee content, model context or repository source travels by default. A task may be administratively closed without verified software. Preserve that difference.

Use a single projection answering **what changed, what was checked, passed, failed, omitted, what supports it, what is unknown and what action comes next**. Keep the existing read-only MCP tools and CLI JSON. A client can paginate stable evidence references. Skills, IDE commands and authorized hooks translate this contract. No client gets implicit command execution. Support Claude Code, Codex, Cursor, Antigravity, OpenCode, Copilot, Gemini CLI, Cline, Roo, Pi, Goose, OpenHands, Zed and Zain via documented capability negotiation. CLI JSON is the fallback. Each named client requires a separate interoperability exercise.

For review, security and test retain A07 priority **2 error → 3 drift → 1 verified finding, FAIL or FLAKY → 4 incomplete → 0 complete**. A verified finding alongside gaps retains both. Error or drift cannot erase existing diagnostic records. An explicit NON_ASSURANCE_PLAN may return zero only as planning output. Apply the stricter A10 explicit comparison rule to review. Keep command-specific check, verify, SBOM and release mappings. Never infer an assurance decision from process exit alone.

Separate unprivileged collection from authenticated GitHub publication. A host projection must match repository, expected event, current candidate, artifact digest, scope and authorized audience. PR head and merge-group head are different candidates. Skipped jobs stay visible. Do not trust repository instructions, fork artifacts or generated comments as publish requests.

## Studio

Preserve #359 direction. Use the existing loopback server and default read-only posture. The first screen starts with candidate and comparison, mandatory obligations and coverage, then blocking conditions, missing proof and a specific next action. The next screen pairs supporting and opposing witnesses against source. From each finding reach the relevant test, repair diff, architecture edge, dependency, runtime trace or platform decision. Compare runs only after indicating changed inputs. No single percentage substitutes for proof.

Borrow the interaction principles of issue triage in Linear, deployment identity in Vercel, changed-line navigation in GitHub, event grouping in Sentry and concise review summaries in CodeRabbit. These are design references, not measured usability results. Preserve keyboard focus across filtering, disclose hidden items, announce changed status in text and restore the invoking control on close. Mirror navigation in Arabic RTL, isolate source paths, hashes and code left-to-right, test mixed-language truncation and never reorder diff signs. Honor reduced motion and OS contrast. Require native screen-reader checks. Keep code editing and autonomous repair in the implementer's workspace.
