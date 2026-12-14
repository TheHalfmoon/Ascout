# Evaluation, performance and final challenge

## Lightweight by construction

These are **proposed pilot budgets**, not observations or production promises. They apply to the Ascout coordinator and workers together except where explicitly indicated. Meter external test/application/model resources separately and also report total end-to-end usage. On overload stop optional work, report omissions, and preserve mandatory requirements.

| Environment | Starting envelope | Degradation rule |
|---|---|---|
| 4–8 GB | One worker, 512 MiB analysis target, streamed partitions, no resident model | Defer deep indexing. Never let eviction imply no affected tests |
| 16 GB | Two workers, 1.5 GiB combined analysis target | One compiler generation per project. Serialize heavyweight workers |
| 32 GB | Up to four workers, 3 GiB analysis target | Admit bounded parallel semantic queries only while resident footprint stays within limits |
| Large monorepo | Retain host cap, immutable project partitions, selective reverse edges | Load on demand. Mark missing partitions. No whole-repository success until complete |
| Optional acceleration | Explicit model or native worker, separate resource reservation and thermal limits | Decline optional lane on insufficient capacity. No remote fallback |

For a future reference workload of 1,000 files, five changed files and a warm local cache on the 16 GB profile, propose p95 below 300 ms to the first **provisional** cached fact and below 2 s for completed Quick deterministic analysis without test execution. Include process startup, identity and evidence writes. Report cold runs separately. Standard includes applicable verification, Deep includes explicitly requested semantic and test work, and Release requires the frozen matrix. Their acceptance measure is total time and resource delta at identical work, including all external startup and teardown. An early streamed result never represents completion.

Cache only content-addressed facts under effective policy, provider and version. Include previously absent files, environment-sensitive resolver inputs and transitive dependencies. Persist sorted projections, never cached success by branch name. Bound worker queues, coalesce identical reads and cancel obsolete work. Report queue delay, content hashing, indexing, model loading, execution and finalization separately. Reserve resources for cancellation and durable evidence writes.

### Challenge to native acceleration

A stage taking 25% of serial time and running twice as fast saves only 12.5% before process overhead. Parallel stages can save nothing on the critical path. Conversely a small stage may cause tail latency or memory exhaustion. Replace the universal cutoffs with a matched decision:

1. Identify the actual user budget violated, including cold start and p95. Compare improved TS, optional Rust worker and existing external implementation on identical full-product inputs.
2. Pre-register a practical minimum. For Quick, propose saving at least 200 ms at p95 or meeting the memory ceiling without slowing p95 by over 5%. For long Deep workloads, propose at least 10% wall-time savings or 20% peak-memory reduction with no more than 5% time regression. Include distribution size, process startup, disk, cancellation and update burden.
3. Alternate paired rounds on quiet native hosts with fixed toolchains, workloads and cache state. Use 30 pairs for feasibility only. Expand until the interval for the target quantile is decision-useful, with a preregistered cap of 200 pairs per class. Reject a default switch on uncertainty, correctness loss, incomplete platform support or unacceptable overhead on small machines. A specialist engine may be justified by **new qualified coverage** even without a speed win.

## AscoutBench

[22 headline tracks](benchmark-plan.json) preserve all 20 historical families as named subgroups. Evaluate review accuracy, severity, precision, recall, F1, false positives per clean review, changed-symbol attribution, explanation validity, source support, conflict handling, independence, selection, mutation, generation, repair, browser, device, runtime, release, performance, native reliability and agent outcomes. Break results down by language, change size, repository family, provider and environment. Track coverage and abstention alongside accuracy. A zero denominator stays undefined.

| Candidate source | Appropriate label | Limitation and admission |
|---|---|---|
| ReviewBench and OCR material | Review relevance and grounded location | Recheck original discussions independently. An accepted comment is not defect truth. ReviewBench repository MIT signal excludes no per-item review |
| SWE-bench and [Verified](https://openai.com/index/introducing-swe-bench-verified/) | Issue resolution with failing-to-passing and retained passing cases | Verify patch scope, hidden behavior, dependency closure and contamination. Human filtering does not ensure complete tests |
| Defects4J and BugsInPy | Reproducible historical Java and Python regressions | Authenticate vulnerable/changed and corrected revisions and case-specific rights. Only authorized isolated regression work |
| SecPRBench, Secure Code Benchmark successor and OpenSSF corpus | Approved defensive labels or synthetic equivalents | Keep security records quarantined until label scope and use rights are independently approved. SecPRBench has unresolved terms |
| Native compiler fixtures, SCIP snapshots, CodeXGLUE | Supported binding or discrimination tasks | A clone label cannot stand in for semantic correctness. Keep fixtures with parent project lineage |
| Mutation engine fixtures and independently authored scenarios | Test strength, reproduction, equivalence and boundary coverage | Exclude unresolved equivalence from decisive denominator and report count. Freeze variants before generator evaluation |

Record dataset version, source and underlying project license, rights to run, retain, reproduce, distribute and train separately. Reject cases lacking rights for the requested operation. Group forks, issue families, related patches, generated variants, translations and near duplicates together. Split by group and time before retrieval, training or threshold tuning. Remove expected answers and indexed repaired versions from retrieval. Record exposure uncertainty for pretrained systems. Use two independent blind labels, adjudicate disagreements, preserve abstention and report residual disagreement. A held-out case used in tuning becomes development data.

**Comparison protocol.** Compare a fixed baseline and competitor on the same authorized inputs, policy, context access, version, time, CPU, memory and token limits. Report product-default and matched-budget modes separately. No private repository transfer to a vendor. Report unavailable products as unmeasured. Score unique applicable defects with verified locations and independent consequence labels. Penalize missed critical defects and false confirmations separately from noisy comments. Report paired project-clustered uncertainty intervals and cost. Never claim superiority from aggregate scores that hide a critical miss, skipped scope or unsupported language.

Use clean and defective changes with blinded reviewers. First pilot 30 positive and 30 negative changes for protocol quality. Fix label issues before sealing a larger confirmatory set. Do not tune against the held-out results. A comparative claim must specify the metric, change class, comparator version, cost envelope and measured uncertainty. Preregister a minimum improvement and noninferiority margins for recall, false alarms and latency. A single unsafe mandatory negative blocks promotion. For agents, randomize order across matched tasks, keep the implementing model fixed and count independently verified outcomes, regressions, time and intervention burden.

## Model strategy

[Model arms](model-evaluation-matrix.json) start with deterministic verification, then prompt-only, retrieval, tools and a multiple-model challenger. Freeze the runtime, weight hash, quantization, tokenizer, template, seed policy, tools and fixture allocation. Compare Qwen Coder and Granite first as smaller instruct candidates, Devstral only with sufficient capacity, DeepSeek after custom terms and code review, StarCoder2 under applicable usage conditions. A proposed founder model is unselected until a sanctioned artifact exists. The prior Model-screen.md license tags are screening leads only.

Use llama.cpp or Ollama for explicit local profiles, MLX where compatible, ONNX Runtime only with verified conversion parity and compatible local endpoints when authorized. Score evidence-supported defect detection, code understanding, security precision, counterexamples, tests, contradiction recall, calibrated abstention, tool discipline, repairs and the added cost of each arm. Preserve deterministic operation when a model is missing. A model can improve ranking or propose a discriminating test. It cannot establish truth by repetition. Consider supervised learning, LoRA or preferences only after a measured residual gap and an approved data register. No private-source training by default. Verify teacher-output rights before distillation.

## Second-pass decisions

| Adversarial question | Design response | What remains unproven |
|---|---|---|
| Can a reviewer outperform a persuasive competitor? | Measure unique independently substantiated defects at matched recall and cost. Assess ranking separately from proof. | No head-to-head trial exists |
| Can duplicated evidence or conflicting tools force a green decision? | Derivation and applicability precede state reduction. Separate report loss from coverage and exit status. | Reducer and adapters still need implementation and independent qualification |
| Can one graph error hide failures from three consumers? | Keep independent compiler witnesses, separate suite discovery and frozen repair oracles. Disable unsound exclusions. | Dynamic dispatch, generated dependencies and cross-service identity |
| Can language breadth or a second security engine amplify error? | Admit per language, rule, predicate and version. One policy owner. Unknown is explicit. | Coverage and rights per engine |
| Can plausible tests or a successful click substitute for behavior? | Require discrimination, state assertions, independent persistence and device-specific controls. | Native environments and flake rates |
| Can repairs or CI certify themselves? | Independent red/green/revert, immutable policy and exact installed artifact. Separate founder release. | Clean release matrix, migration and rollback |
| Can ordinary machines and AI-free workflows remain viable? | Preserve baseline, bounded queues and opt-in workers. No compulsory hosted system. | Real end-to-end measurements |
| Can every agent and Bostan consume a truthful answer? | One typed report with omissions and next action. Separate organizational closure from verification. | Client-by-client interoperability and permission boundaries |
| Are we copying enough? | Keep existing qualified paths, prefer exact schemas and native runners, withhold uncertain closures. | No complete external parity or rights audit |
| Is the plan finite? | Minimum G/H/I, Q and E join at Z. Reject inconclusive optional pilots without adding endless prerequisites. | Founder authorization and actual evidence |

The most serious remaining risk is an incorrect **acceptance specification** shared even by genuinely independent tools. Require a distinct stakeholder or authoritative contract for consequential requirements and an independently designed negative case. Where the intended behavior itself is ambiguous, request a decision and withhold that claim. Independence of implementation cannot rescue a mistaken objective.
