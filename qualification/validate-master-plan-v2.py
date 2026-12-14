#!/usr/bin/env python3
"""Independent V2-aware structural & negative-control validator for Astra Master Plan V2.
Reads git commit c094d7022ff8091c8745630aea8337f2e6ade731 directly via git plumbing (or exported dir)
and never auto-grants implementation or production authorization.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from copy import deepcopy
from pathlib import Path
from typing import Any

V2_COMMIT = "c094d7022ff8091c8745630aea8337f2e6ade731"
V1_COMMIT = "79429cf86003f6e2f18919af3d0301c652e3d2b8"
BASE_COMMIT = "f9b539c6449277fa6c25021cd7a94ae5bf093b88"
BRAND_COMMIT = "8a53e41938c13ef3270903fb5c9402372a6a9201"
PR_G_SHA = "7625f21117321ed76c7eefddffe430519a08287f"
PR_H_SHA = "7af5a54e1192b64f531e51474fec0f610515d6dd"
PR_I_SHA = "39e186800a9ca399e647088b7fb4ff451420f5ab"
ARTEMIS_PIN = "371aa6df56880643da57b30da936e9812fb0ec66"
ARTEMIS_SUBTREE = "697c3fe48b51b8453938989f383b4a8471a4f5a1"
OCR_PIN = "5f8e5ab328e1449ba4d5f14d2a7542117543d753"
VERCEL_PIN = "ea8aa4060cf4fb8cd39737ce8ab21c4e0f40c741"
GITLEAKS_PIN = "83d9cd684c87d95d656c1458ef04895a7f1cbd8e"
SHA40 = re.compile(r"^[a-f0-9]{40}$")

REQUIRED_JSON_ARTIFACTS = [
    "architecture-decisions",
    "artemis-delta",
    "baseline-benchmark",
    "benchmark-plan",
    "capability-matrix",
    "competitive-matrix",
    "dependency-graph",
    "evidence-contracts",
    "graph-probe",
    "language-support-matrix",
    "model-evaluation-matrix",
    "portfolio-repositories",
    "release-gates",
    "repository-state",
    "research-links",
    "security-engine-matrix",
    "source-inventory",
    "source-transplant-ledger",
    "test-engine-matrix",
    "work-orders",
]

EXPECTED_ORDER_IDS = set("GHIQEBPRVAMSDTUNFWXYCJZ")


class ValidationFailure(ValueError):
    def __init__(self, location: str, message: str) -> None:
        super().__init__(f"[{location}] {message}")
        self.location = location


def require(cond: bool, location: str, message: str) -> None:
    if not cond:
        raise ValidationFailure(location, message)


def check_json_depth(node: Any, depth: int = 0, limit: int = 24) -> None:
    if depth > limit:
        raise ValidationFailure("json-parser", f"JSON nesting exceeds limit {limit}")
    if isinstance(node, dict):
        for v in node.values():
            check_json_depth(v, depth + 1, limit)
    elif isinstance(node, list):
        for v in node:
            check_json_depth(v, depth + 1, limit)


def strict_json_loads(raw_bytes: bytes, label: str) -> Any:
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValidationFailure(label, f"Duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    parsed = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    check_json_depth(parsed)
    return parsed


def git_out(repo_root: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=repo_root).decode("utf-8")


def git_bytes(repo_root: Path, *args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=repo_root)


def git_diff_names(repo_root: Path, a: str, b: str) -> list[str]:
    out = git_out(repo_root, "diff", "--name-only", a, b).strip()
    return [line for line in out.splitlines() if line]


def load_v2_from_git(repo_root: Path, export_dir: Path | None = None) -> tuple[dict[str, Any], dict[str, str]]:
    require(git_out(repo_root, "rev-parse", f"{V2_COMMIT}^{{commit}}").strip() == V2_COMMIT, "git", "Missing V2 commit")
    require(git_out(repo_root, "rev-parse", f"{V2_COMMIT}^").strip() == V1_COMMIT, "git", "Unexpected V2 parent")
    require(git_out(repo_root, "merge-base", V2_COMMIT, BASE_COMMIT).strip() == BASE_COMMIT, "git", "Missing base commit")

    changed_all = git_diff_names(repo_root, BASE_COMMIT, V2_COMMIT)
    non_planning = [p for p in changed_all if not p.startswith("docs/ascout/master-plan/")]
    require(len(non_planning) == 0, "git.purity", f"Non-planning paths modified: {non_planning}")

    tree_files = git_out(repo_root, "ls-tree", "-r", "--name-only", V2_COMMIT, "docs/ascout/master-plan/").splitlines()
    data: dict[str, Any] = {}
    texts: dict[str, str] = {}

    for p in tree_files:
        raw = git_bytes(repo_root, "show", f"{V2_COMMIT}:{p}")
        rel = p[len("docs/ascout/master-plan/") :]
        if export_dir is not None:
            exp_file = export_dir / rel
            require(exp_file.is_file(), f"export:{rel}", "Missing exported Master-plan file")
            require(exp_file.read_bytes() == raw, f"export:{rel}", "Exported copy differs from Git blob")
        text = raw.decode("utf-8")
        texts[rel] = text
        if rel.endswith(".json"):
            stem = rel[:-5]
            data[stem] = strict_json_loads(raw, rel)

    for req in REQUIRED_JSON_ARTIFACTS:
        require(req in data, "artifacts", f"Missing required JSON artifact: {req}.json")
    return data, texts


def validate_v2(
    data: dict[str, Any],
    texts: dict[str, str],
    repo_root: Path,
    private_tokens: list[str] | None = None,
) -> None:
    state = data["repository-state"]
    require(state.get("base") == BASE_COMMIT, "repository-state.base", "Unexpected engineering baseline")
    pulls_by_num = {str(p["number"]): p for p in state["pulls"]}
    refs: dict[str, str] = {"main": BASE_COMMIT}
    for num, pr in pulls_by_num.items():
        require(SHA40.fullmatch(pr["sha"]) is not None, f"repository-state.pulls.{num}", "Invalid PR SHA")
        refs[num] = pr["sha"]

    # Exact stacked PR contribution checks against live git object DB
    require({"824", "825", "826", "359"} <= set(pulls_by_num), "repository-state.pulls", "Missing expected open PRs")
    require(pulls_by_num["824"]["sha"] == PR_G_SHA, "pulls.824.sha", "Unexpected G SHA")
    require(pulls_by_num["825"]["sha"] == PR_H_SHA, "pulls.825.sha", "Unexpected H SHA")
    require(pulls_by_num["826"]["sha"] == PR_I_SHA, "pulls.826.sha", "Unexpected I SHA")
    require(pulls_by_num["359"]["sha"] == BRAND_COMMIT, "pulls.359.sha", "Unexpected #359 SHA")

    g_git_delta = git_diff_names(repo_root, BASE_COMMIT, PR_G_SHA)
    h_git_delta = git_diff_names(repo_root, PR_G_SHA, PR_H_SHA)
    i_git_delta = git_diff_names(repo_root, PR_H_SHA, PR_I_SHA)
    require(len(g_git_delta) == 3 and g_git_delta == sorted(pulls_by_num["824"]["delta"]), "pulls.824.delta", f"G delta mismatch: {g_git_delta}")
    require(len(h_git_delta) == 11 and h_git_delta == sorted(pulls_by_num["825"]["delta"]), "pulls.825.delta", f"H delta mismatch: {h_git_delta}")
    require(len(i_git_delta) == 2 and i_git_delta == sorted(pulls_by_num["826"]["delta"]), "pulls.826.delta", f"I delta mismatch: {i_git_delta}")
    require(len(pulls_by_num["359"]["delta"]) == 10, "pulls.359.delta", "Expected 10 brand paths on #359")

    # 23 Work Orders & DAG
    orders = data["work-orders"]
    graph = data["dependency-graph"]
    require(len(orders) == 23, "work-orders", f"Expected 23 work orders, got {len(orders)}")
    order_ids = [o["id"] for o in orders]
    require(len(set(order_ids)) == 23 and set(order_ids) == EXPECTED_ORDER_IDS, "work-orders.ids", "Work-order ID mismatch")

    prereq = graph["prerequisites"]
    require(set(prereq.keys()) == EXPECTED_ORDER_IDS, "dependency-graph.prerequisites", "Missing/extra prerequisite keys")

    by_id = {o["id"]: o for o in orders}
    # Verify DAG acyclic + prerequisite match via topological Kahn walk
    in_deg = {k: len(prereq[k]) for k in prereq}
    queue = sorted([k for k, d in in_deg.items() if d == 0])
    visited = 0
    while queue:
        cur = queue.pop(0)
        visited += 1
        for nxt, deps in prereq.items():
            if cur in deps:
                in_deg[nxt] -= 1
                if in_deg[nxt] == 0:
                    queue.append(nxt)
    require(visited == 23, "dependency-graph", "Cycle detected in dependency graph")

    # Ledger pins
    ledger = data["source-transplant-ledger"]
    ledger_by_id = {row["id"]: row for row in ledger}
    require(len(ledger) == 20 and len(ledger_by_id) == 20, "source-transplant-ledger", "Expected 20 unique ledger rows")
    for row in ledger:
        require(SHA40.fullmatch(row["revision"]) is not None, f"ledger.{row['id']}", "Invalid revision SHA")
        require(row["copyNow"] is False, f"ledger.{row['id']}.copyNow", "copyNow must be False on planning branch")

    # Existing pins preserved
    require(ledger_by_id["ART"]["revision"] == ARTEMIS_PIN, "ledger.ART", "Artemis pin mismatch")
    require(ledger_by_id["OCR"]["revision"] == OCR_PIN, "ledger.OCR", "OCR pin mismatch")
    require(ledger_by_id["VERCEL"]["revision"] == VERCEL_PIN, "ledger.VERCEL", "Vercel pin mismatch")
    require(ledger_by_id["GITLEAKS"]["revision"] == GITLEAKS_PIN, "ledger.GITLEAKS", "Gitleaks pin mismatch")
    actual_artemis_tree = git_out(repo_root, "rev-parse", f"{BASE_COMMIT}:vendor/google-artemis").strip()
    require(actual_artemis_tree == ARTEMIS_SUBTREE, "artemis.subtree", "Artemis tree mismatch at base")
    ad = data["artemis-delta"]
    require((len(ad["added"]), len(ad["removed"]), len(ad["changed"])) == (53, 32, 172), "artemis-delta", "Unexpected Artemis delta counts")

    req_fields = "objective files preserve copy steps tests security performance acceptance rollback evidence".split()
    for o in orders:
        oid = o["id"]
        require(prereq[oid] == o["depends"], f"work-orders.{oid}.depends", "Disagrees with dependency-graph")
        require(o["revision"] == refs.get(o["ref"]), f"work-orders.{oid}.revision", "Revision does not match pinned PR/main ref")
        for f in req_fields:
            require(bool(o.get(f)), f"work-orders.{oid}.{f}", "Missing required work-order field")
        require(isinstance(o.get("authorization"), str) and o["authorization"].startswith("HOLD"), f"work-orders.{oid}.authorization", "Expected HOLD authorization")
        require(isinstance(o.get("futureCommands"), list) and len(o["futureCommands"]) > 0, f"work-orders.{oid}.futureCommands", "Missing futureCommands")
        for pin in o.get("comparisonPins", []):
            require(pin in ledger_by_id, f"work-orders.{oid}.comparisonPins", f"Unknown ledger pin {pin!r}")
        if o["ref"] != "main":
            pr_delta = pulls_by_num[o["ref"]]["delta"]
            require(set(o["files"]) <= set(pr_delta), f"work-orders.{oid}.files", "Files exceed PR delta")
            if oid in {"G", "H", "I"}:
                require(o["files"] == pr_delta, f"work-orders.{oid}.files", "G/H/I files must match exact PR delta")
        else:
            for src_file in o["files"]:
                # Verify source path existed at base commit f9b539c6
                code = subprocess.run(["git", "cat-file", "-e", f"{BASE_COMMIT}:{src_file}"], cwd=repo_root).returncode
                require(code == 0, f"work-orders.{oid}.files", f"Missing file at base commit: {src_file}")

    # Critical path schedule checks
    min_chain = graph["criticalByScope"]["minimum"]
    rep_chain = graph["criticalByScope"]["withRepair"]
    require(min_chain == ["G", "H", "I", "Z"], "dependency-graph.criticalByScope.minimum", "Unexpected minimum chain")
    require(sum(by_id[k]["estimateDays"] for k in min_chain) == 12, "dependency-graph.minimumDays", "Minimum chain should equal 12 days")
    require(rep_chain == ["E", "R", "T", "U", "F", "Z"], "dependency-graph.criticalByScope.withRepair", "Unexpected repair chain")
    require(sum(by_id[k]["estimateDays"] for k in rep_chain) == 27, "dependency-graph.repairDays", "Repair chain should equal 27 days")
    require(graph["historicalV1"]["effort"] == 90, "dependency-graph.historicalV1.effort", "Expected 90 historical effort days")

    # Architecture decisions 1-to-1
    dec_orders = {d["order"] for d in data["architecture-decisions"]}
    require(len(data["architecture-decisions"]) == 23 and dec_orders == EXPECTED_ORDER_IDS, "architecture-decisions", "Must match 23 work orders")

    # Capability matrix pins (Allow PR #824/#825/#826 refs or main base)
    valid_cap_refs = set(refs.values())
    for cap in data["capability-matrix"]:
        require(cap["revision"] in valid_cap_refs, f"capability-matrix.{cap['domain']}", "Unknown revision pin")

    # 142 external sources (99 V1 + 43 V2)
    inv_obs = data["source-inventory"]["observed"]
    require(len(inv_obs) == 142, "source-inventory", f"Expected 142 sources, got {len(inv_obs)}")
    require(len({s["repository"] for s in inv_obs}) == 142, "source-inventory.unique", "Duplicate external repository identity")
    v1_sources = [s for s in inv_obs if s.get("observedAt") == "2026-12-12"]
    v2_sources = [s for s in inv_obs if s.get("observedAt") == "2026-12-13"]
    require(len(v1_sources) == 99 and len(v2_sources) == 43, "source-inventory.split", "Expected 99 historical + 43 V2 sources")
    for s in inv_obs:
        require(SHA40.fullmatch(s["revision"]) is not None, f"source-inventory.{s['repository']}", "Invalid revision")
        require(isinstance(s.get("clearance"), str) and s["clearance"].startswith("HOLD"), f"source-inventory.{s['repository']}.clearance", "Expected HOLD clearance")
        h2 = s.get("headAtV2")
        require(isinstance(h2, dict) and SHA40.fullmatch(h2.get("revision", "")) is not None, f"source-inventory.{s['repository']}.headAtV2", "Missing valid headAtV2 revision")
        if not h2.get("truncated", False) and h2.get("tree"):
            require(SHA40.fullmatch(h2["tree"]) is not None and h2["tree"] != h2["revision"], f"source-inventory.{s['repository']}.headAtV2.tree", "Tree ID matches commit ID")
    for s in v1_sources:
        require(s["treeQueryRef"] == s["revision"], f"source-inventory.{s['repository']}.treeQueryRef", "Expected treeQueryRef == revision")
        if not s["truncated"]:
            require(SHA40.fullmatch(s["reconstructedRootTree"]) is not None and s["reconstructedRootTree"] != s["revision"], f"source-inventory.{s['repository']}.reconstructedRootTree", "Reconstructed root tree matches commit ID")

    # 88 Portfolio rows (83 resolved + 5 unresolved; zero private leakage)
    port = data["portfolio-repositories"]
    require(len(port) == 88, "portfolio-repositories", f"Expected 88 portfolio entries, got {len(port)}")
    same_cnt = sum(1 for r in port if r.get("v2HeadObservation") == "same")
    unres_cnt = sum(1 for r in port if r.get("v2HeadObservation") == "unresolved")
    require(same_cnt == 83 and unres_cnt == 5, "portfolio-repositories.heads", f"Expected 83 same + 5 unresolved, got {same_cnt}/{unres_cnt}")
    for row in port:
        if row["visibility"] != "public":
            require(
                set(row.keys()) == {"id", "visibility", "depth", "v2HeadObservation", "v2Read", "ownership"},
                f"portfolio-repositories.private.{row['id']}",
                f"Private row exposes forbidden fields: {sorted(row.keys())}",
            )

    # Privacy/leak scan across all texts in docs/ascout/master-plan
    for fname, body in texts.items():
        require((chr(67) + ":" + chr(92) + "Users" + chr(92)) not in body and (chr(67) + ":/Users/") not in body, f"privacy:{fname}", "Raw Windows user path found")
        if private_tokens:
            for tok in private_tokens:
                require(tok not in body, f"privacy:{fname}", "Private portfolio identifier leaked in planning tree")

    # Benchmarks (22 headline + 20 historical), 36 comparisons, 5 model arms, 19 languages
    bp = data["benchmark-plan"]
    require(len(bp["tracks"]) == 22, "benchmark-plan.tracks", f"Expected 22 tracks, got {len(bp['tracks'])}")
    require(len(bp["historicalTracks"]) == 20, "benchmark-plan.historicalTracks", "Expected 20 historical subgroups")
    cm = data["competitive-matrix"]
    require(len(cm) == 36, "competitive-matrix", f"Expected 36 rows, got {len(cm)}")
    for row in cm:
        require(row["order"] in EXPECTED_ORDER_IDS, f"competitive-matrix.{row['product']}", "Unknown order")
        require(row["measured"] is False and row["competitiveMeasurement"] is None, f"competitive-matrix.{row['product']}", "Unsupported measurement flag")

    models = data["model-evaluation-matrix"]
    expected_arms = ["deterministic", "prompt only", "retrieval", "retrieval and tools", "multi-model"]
    for m in models:
        require(m["arms"] == expected_arms, f"model-evaluation-matrix.{m['candidate']}", "Unexpected 5 model arms")
        require(m["score"] is None, f"model-evaluation-matrix.{m['candidate']}", "Unrun model cannot have non-null score")

    for lang in data["language-support-matrix"]:
        require(lang["productionSemanticClaim"] is False, f"language-support-matrix.{lang['language']}", "Production claim must be False")
        require(lang["admittedSemanticTiers"] == [], f"language-support-matrix.{lang['language']}", "Admitted tiers must be empty")

    # Evidence contracts + PROOF.md A07 exit order
    ec = data["evidence-contracts"]
    require(ec["frozen"] == ["ReceiptV1", "ClaimAssessmentV1"], "evidence-contracts.frozen", "Frozen receipt/assessment contracts altered")
    require(len(ec["findingPrecedence"]) == 6, "evidence-contracts.findingPrecedence", "Expected 6 finding states")
    proof_md = texts.get("PROOF.md", "")
    require("2 error → 3 drift → 1 verified finding" in data["work-orders"][0].get("objective", "") or "**2 error → 3 drift → 1 verified finding, FAIL or FLAKY → 4 incomplete → 0 complete**" in texts.get("DESIGN.md", ""), "DESIGN.md", "Missing A07 exit priority contract")
    require("State reduction in priority order" in proof_md, "PROOF.md", "Missing state reduction table")

    # 7 release gates
    rg = data["release-gates"]
    require(rg["production"] == "NO-GO", "release-gates.production", "Production must remain NO-GO")
    require(rg["implementation"] == "NO-GO from plan alone", "release-gates.implementation", "Implementation must remain NO-GO from plan alone")
    expected_gates = {"design", "ci", "native", "contracts", "source", "review", "release"}
    gates = rg["gates"]
    require(len(gates) == 7 and {g["id"] for g in gates} == expected_gates, "release-gates.gates", "Gate set mismatch")
    for g in gates:
        require(g["status"] == "pending" and bool(g["requiredEvidence"]), f"release-gates.{g['id']}", "Gate status must be pending with evidence spec")


def run_negative_controls(data: dict[str, Any], texts: dict[str, str], repo_root: Path) -> int:
    mutations: list[tuple[str, Any]] = []

    def add(name: str, mutator: Any) -> None:
        mutations.append((name, mutator))

    add("dependency_cycle", lambda d, _t: d["work-orders"][0]["depends"].append("Z"))
    add("deleted_gate", lambda d, _t: d["release-gates"]["gates"].pop())
    add("duplicate_gate", lambda d, _t: d["release-gates"]["gates"].append(deepcopy(d["release-gates"]["gates"][0])))
    add("production_go_flip", lambda d, _t: d["release-gates"].__setitem__("production", "GO"))
    add("implementation_go_flip", lambda d, _t: d["release-gates"].__setitem__("implementation", "GO"))
    add("dropped_h_file", lambda d, _t: d["work-orders"][1]["files"].pop())
    add("widened_g_delta", lambda d, _t: d["work-orders"][0]["files"].append("src/cli.ts"))
    add("duplicate_source_id", lambda d, _t: d["source-inventory"]["observed"][1].__setitem__("repository", d["source-inventory"]["observed"][0]["repository"]))
    add("unpinned_donor_sha", lambda d, _t: d["source-transplant-ledger"][0].__setitem__("revision", "HEAD"))
    add("commit_as_root_tree", lambda d, _t: d["source-inventory"]["observed"][0].__setitem__("reconstructedRootTree", d["source-inventory"]["observed"][0]["revision"]))
    add("non_hold_clearance", lambda d, _t: d["source-inventory"]["observed"][0].__setitem__("clearance", "APPROVED"))
    add("unknown_ledger_pin", lambda d, _t: d["work-orders"][0]["comparisonPins"].append("UNKNOWN_DONOR"))
    add("private_portfolio_leak", lambda d, _t: d["portfolio-repositories"][0].__setitem__("repository", "TheHalfMoon/SecretRepo"))
    add("measured_competitor_claim", lambda d, _t: d["competitive-matrix"][0].__setitem__("measured", True))
    add("non_null_model_score", lambda d, _t: d["model-evaluation-matrix"][0].__setitem__("score", 0.99))
    add("altered_frozen_contract", lambda d, _t: d["evidence-contracts"].__setitem__("frozen", ["ReceiptV2"]))
    add("non_hold_work_order_auth", lambda d, _t: d["work-orders"][0].__setitem__("authorization", "AUTHORIZED"))

    for name, fn in mutations:
        d_copy = deepcopy(data)
        t_copy = dict(texts)
        fn(d_copy, t_copy)
        try:
            validate_v2(d_copy, t_copy, repo_root)
        except ValidationFailure:
            continue
        raise RuntimeError(f"Negative control escaped validation: {name}")

    # Control 18: duplicate JSON key
    try:
        strict_json_loads(b'{"a": 1, "a": 2}', "dup-key-test")
    except ValidationFailure:
        return len(mutations) + 1
    raise RuntimeError("Negative control escaped validation: duplicate_json_key")


def main() -> int:
    repo_root = Path(sys.argv[1]).resolve()
    export_dir = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
    private_tokens: list[str] = []
    # Check optionally against explicit local private index path passed via argv[3] (never stored/printed)
    priv_arg = sys.argv[3] if len(sys.argv) > 3 else None
    priv_path = Path(priv_arg).resolve() if priv_arg else None
    if priv_path is not None and priv_path.is_file():
        priv_rows = json.loads(priv_path.read_text("utf-8"))
        for row in priv_rows:
            if row.get("visibility") == "private" and isinstance(row.get("repository"), str):
                private_tokens.append(row["repository"])

    data, texts = load_v2_from_git(repo_root, export_dir)
    validate_v2(data, texts, repo_root, private_tokens)
    neg_count = run_negative_controls(data, texts, repo_root)
    print(
        json.dumps(
            {
                "status": "PASS",
                "v2_commit": V2_COMMIT,
                "parent_commit": V1_COMMIT,
                "base_commit": BASE_COMMIT,
                "json_artifacts": len(REQUIRED_JSON_ARTIFACTS),
                "work_orders": 23,
                "external_sources": 142,
                "portfolio_rows": 88,
                "benchmark_tracks": 22,
                "historical_tracks": 20,
                "competitive_rows": 36,
                "model_candidates": 6,
                "release_gates": 7,
                "negative_controls_passed": neg_count,
                "authority_note": "Structural & consistency validation only; does not authorize execution or release.",
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
