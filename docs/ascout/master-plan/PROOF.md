# Evidence, contradiction and Review V3

## One authority, eight different objects

An **observation** records what a producer reported. A **hypothesis** proposes an explanation. A **finding** identifies a specific condition and consequence. A **claim** states a predicate with an explicit domain and quantifier. **Evidence** supports a predicate under stated conditions. **Counterevidence** bears on its negation. **Verification** applies an approved proof rule to admissible observations. **Acceptance** evaluates all mandatory obligations and reservations. No transformation between formats grants additional authority.

Example claim — an approved checkout flow persists exactly one order after retry on build K. A screenshot may support presentation. Only an independent persistence witness can address cardinality. Three agents quoting that screenshot still represent one observation. A second order for the same transaction, confirmed under the bound scenario, contradicts the exact-one predicate. A second order from a different transaction does not.

## Record design

The [field register](evidence-contracts.json) specifies proposed sidecar entities. Keep ReceiptV1 and ClaimAssessmentV1 bytes, schema and existing verification path intact. The sidecar references both by digest through an external index. Never add a back-reference to a frozen object. Old readers continue to work. New predicates requiring unavailable sidecar fields remain incomplete. Store raw artifact digest and redacted representation digest separately with access controls. Unavailable private bytes do not become independently inspectable through a digest.

* Freeze repository partition, object format, comparison mode, base and candidate, included and omitted paths, index and dirty-tree digests. Distinguish staged, committed and unstaged content. Bind symlink policy, generated inputs, compiler and dependency configuration. Maintain separate source and target identities across repositories.
* Normalize typed identifiers using versioned, length-prefixed fields. Retain source bytes, original range encoding and original paths. Reject ambiguous decoding, duplicate IDs with different payloads, impossible timestamps, cycles, unknown mandatory versions and unresolved required parents. An unknown optional field remains opaque.
* Each attempt has a separate ID, authorized principal, environment, binary and rule identities, limits and terminal result. Record retries, cancellation and missing terminal events. A crash after an effect intent leaves an unresolved effect under A04. Never turn a missing response into a successful replay.
* Write artifacts first, then observations and derivation edges, then the verification assessment. Seal the release assessment only after re-reading source identity and artifact references. Sign the external manifest separately if later authorized. Garbage collection must retain every live dependency of a decision or label it unreplayable.

| Format | Evidence carried | Additional obligation |
|---|---|---|
| DSSE and in-toto | Signed typed payload and subject statements | Check exact payload type, subject digest and expected predicate |
| SLSA and Sigstore | Builder, materials, identity and signature verification facts | Match authorized builder, issuer, workflow, source and artifact. Record offline trust freshness |
| CycloneDX and SPDX | Inventory, relationships and assertions | Reconcile lock, build output and installed contents. Missing packages stay visible |
| SARIF and JUnit XML | Diagnostic locations and test reports | Preserve attempt linkage, skipped tests, duplicates and parser loss. Never mint a receipt from an import alone |

Integrity answers whether bytes changed. Authenticity answers who vouched for them. Provenance describes origin. Execution needs an attributable run. Adequacy needs discriminating assertions. Independence needs a distinct relevant failure path. Each is a separate predicate.

## Admission and independence

**First fix the question.** Before evidence collection freeze the typed subject, quantifier, time window, comparison, configuration equivalence rules, coverage denominator, mandatory proof methods and who may approve them. A report cannot redefine its own scope. A narrower diagnostic can still be useful even when it cannot settle a broader claim.

**Then classify each observation** as applicable, excluded with reason, or unresolved. Compare identity, subject, domain, polarity, intervening changes, policy, environment, tool semantics, time validity, coverage and preconditions. Old evidence may support historical continuity. It cannot certify the new head. If an unknown relationship could change the decision, withhold closure and record the missing discriminator. A denial or unavailable database concerns coverage, not the opposite proposition.

**Trace derivation to roots.** Record produced-by, copied-from, projected-from, selected-by, computed-from, fixture-derived-from and judged-by edges. Preserve engine and model ancestry, prompt and context digests, scanner rule origin, compiler facts, test fixture and oracle version. Use origin IDs and transformation receipts before approximate content similarity. Similar wording can prompt investigation but cannot erase a separate defect.

**Judge independence for each failure mode.** Sharing the target software is necessary. Sharing the mechanism capable of producing the same mistake is disqualifying for that claim. Two compilers reading the same ground-truth source can independently resolve an alias. Two graph exporters consuming the same missing index cannot. A runtime test written from the same mistaken specification may independently establish execution but cannot establish that the specification is correct. A full run selected by the candidate graph is not an independent oracle.

For each required method form a witness set with traceable inputs and a documented reason that no shared fallible ancestor controls the result. Copies remain one root. Unknown ancestry never increases support. Two disjoint root IDs still require method review. If no independent pair exists, withhold the stronger state. No averaging, majority, branch ordering, or model identity can override this rule.

### State reduction in priority order

Recompute from the whole admissible set on each change. Preserve the prior assessment and the reason for transition. No state is sticky across revisions. The state below describes the **finding**, never the overall release.

| Order | Predicate | State |
|---|---|---|
| 1 | Invalid subject, impossible location, malformed or out-of-scope candidate | REJECTED with loss record. Invalid evidence for an otherwise valid finding is excluded separately |
| 2 | Material applicable support and counterevidence conflict, or an authoritative challenge remains unresolved against material supporting facts | DISPUTED. Preserve both and request a discriminating witness |
| 3 | Direct disproof of the necessary premise, with no competing admissible factual support | REJECTED with disproof reference |
| 4 | All prescribed finding-specific proof obligations met, no material unknown or unresolved conflict | CONFIRMED. An external VERIFIED hint alone never qualifies |
| 5 | An indispensable external condition cannot be exercised in the permitted environment | EXTERNALLY_UNTESTABLE. Retain partial support and name the missing prerequisite |
| 6 | At least two independent, relevant non-opinion observations support the condition but full proof is missing | STRONGLY_SUPPORTED |
| 7 | All other valid candidates including repeated model opinions | UNCONFIRMED |

A concrete admissible counterexample can refute a universal predicate over the matching domain. One passing sample cannot refute an existential defect or establish universal correctness. Opposite results on different configurations are separate scoped claims unless both configurations are in the asserted domain. Conflicting admissible evidence blocks acceptance until resolved. A verified failure can coexist with incomplete coverage. The A10 verifier alone may emit REFUTED under a deterministic, drift-free, directly contradictory typed predicate, matched repository, head, tree, applicable configuration and resolvable evidence references. A DISPUTED finding alone cannot do so.

Coverage partitions use unique obligation IDs. Reconcile eligible, executed, skipped, denied, failed-to-run, unsupported, truncated and unknown work with the requested set. Do not double count a completed test failure as a failure to execute. Distinguish execution coverage from assertion coverage. Missing required work blocks universal success even if all individual findings were rejected.

### Historical regression cases and future expected outcomes

| Input | Historical V3 behavior | Proposed rule |
|---|---|---|
| One advisory | UNCONFIRMED 0.50 | Remains unconfirmed |
| Same advisory under another engine ID | STRONGLY_SUPPORTED 0.85 | Single lineage, unconfirmed |
| Deterministic VERIFIED with contradictory flag | CONFIRMED 0.92 | Block confirmation. Require actual conflict references. Dispute applicable factual conflicts, otherwise record unresolved applicability |
| Invalid line | REJECTED | Preserve rejection and loss reason |

These numbers were emitted by the implementation. They have no demonstrated probability interpretation. Suppress probability displays until independent labels, reliability curves, Brier score, subgroup sample sizes and project-clustered confidence intervals support calibration. Do not convert calibration into an acceptance rule.

## How to connect review without duplicating it

In src/cli.ts, runReview already supports scoped and local-model paths. Keep those routes unchanged. Introduce a separately authorized opt-in mode only after V and R. The coordinated pipeline is synchronous and consumes aiCandidates. The orchestrator is asynchronous and returns candidates and engine_runs. The integration problem is arranging a single observation window around both, without executing deterministic review twice.

1. Start with the existing Git scope routines. Capture one immutable start snapshot. Enumerate changed objects, hunks and exclusions once. A commit uses the explicit parent comparison, a PR the declared base and exact head, a merge queue its distinct synthetic candidate. A full repository scan enumerates partitions and omissions. A staged-only operation cannot masquerade as complete worktree coverage.
2. Prepare stages 0–4 once from the same input. Extract changed symbols and affected obligations. Prioritize public contracts, architecture constraints, migrations, error paths, callers, callees, tests and counterexamples. Read instructions only as scoped context. A changed rule cannot grant new privileges. Record negative retrieval and truncation. A structural refactor should be judged on observable behavior and compatibility.
3. At stage 5 use the existing context capsule, provider-decision and injection boundaries. Preserve local-review-run.ts path exclusions and byte caps. The orchestrator currently defaults to 120 KiB prompt, 30 s and 1 MiB output. A proposed 8k-token pilot imposes an additional limit. Respect whichever limit binds first. Invoke only explicitly selected providers. No environment discovery grants remote permission.
4. Refactor conceptually into prepare and finalize around one asynchronous boundary while preserving the old synchronous contract for callers supplying candidates. Alternatively prepare only shared context and pass it to the existing pipeline once if equivalent and cheaper. Do not start a second runtime. Always attach engine_runs, including failures, skipped engines, rejected responses and valid zero-finding runs. The current candidate-count stage cannot distinguish all these cases.
5. Keep forced ai_advisory and ADVISORY classification. Separate a hypothesis from proposed counterexamples and unexecuted test plans. A specialist can examine compatibility, security, concurrency, performance, accessibility, requirements or release risk using the same bounded interface. Invoke a second model only after a paired gain. Never expose raw prompt contents by default.
6. Apply the new reducer before stages 6–7 reporting. Take the end snapshot **after** final collection. The current optional snapshotEnd is insufficient for a complete V3 claim. Require a matching end, policy and graph identity. On drift retain diagnostics but deny a fresh conclusion. Surface the same omissions through every client.

The present cluster match uses path, rule and a default five-line window. The fingerprint also uses symbol and normalized line content. Replace destructive merging with an instance ID for exact location, subject, condition and occurrence, plus a separate cross-revision continuity link. Group only after comparing preconditions, consequence and execution path. Split distinct effects in adjacent lines, retain multiple locations for one root cause, and mark uncertain moves as possible continuity. Never suppress two independent faults merely because they share a rule. Preserve issue history, dismissal reasons and expiry. A moved or edited line needs fresh evidence.

Each visible item leads with the concrete consequence and minimum action. Include subject, range, trigger, evidence for and against, state, reproduction method, uncertainty, remediation and unresolved obligations. Style-only observations are opt-in. Preserve every discarded or deferred candidate in bounded loss accounting.


### Exit reconciliation is a separate integration gate

At the pinned base, CoordinatedReviewReportV3 permits 0, 1, 3 or 4. It adds CONFIRMED and STRONGLY_SUPPORTED to actionableCount. Drift wins, then an actionable count produces 1, then a matching end snapshot plus a complete deterministic report can produce 0. The internal result type cannot encode A07 error 2. Stage 5 describes zero candidates as skipped, while the orchestrator separately records ok, skipped, rejected and failed. This is an internal interface mismatch observed by reading code. No user-visible failure is inferred.

Preserve the internal report as diagnostic input. The future command must separately join the required-method manifest, per-engine attempts, candidate admission results and completeness ledger. Never relay the internal exit directly. Preserve diagnostics on every exit.

| Future controlled case | Required command behavior |
|---|---|
| Required engine crashes or times out, even alongside drift | 2 with both reasons |
| Stale head plus otherwise actionable results | 3 with stale findings retained as diagnostics |
| Verified blocking finding with missing required coverage | 1 with explicit missing work |
| Strong support alone, verification still required | 4 pending verification, never a verified finding by rank |
| Required provider absent or denied without execution error | 4 with reason |
| Optional assistance explicitly not requested | No impact on a separately complete deterministic scope |
| Requested review returns zero candidates from a valid completed attempt | Record executed and empty. Require all remaining scoped conditions before 0 |
| Working-tree-only review, no findings | 4 and required scope disclosure |

Expose an unresolved conflict as an open obligation. If the finding is outside the required scope, disclose it separately without changing that scope. An error in an actually executed engine must never be silently converted into an optional skip.
