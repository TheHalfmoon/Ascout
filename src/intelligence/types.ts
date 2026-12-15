export type SupportedIntelLanguageV1 =
  | "typescript"
  | "javascript"
  | "python"
  | "rust"
  | "go"
  | "java"
  | "sql"
  | "yaml"
  | "json";

export type SymbolKindV1 =
  | "function"
  | "method"
  | "class"
  | "interface"
  | "type"
  | "struct"
  | "trait"
  | "enum"
  | "const"
  | "route"
  | "table"
  | "test"
  | "config_key";

export interface SymbolNodeV1 {
  readonly name: string;
  readonly kind: SymbolKindV1;
  readonly exported: boolean;
  readonly line: number;
  readonly signature_hint?: string;
}

export interface ImportRecordV1 {
  readonly specifier: string;
  readonly names: readonly string[];
  readonly line: number;
}

export interface CallSiteRecordV1 {
  readonly callee: string;
  readonly line: number;
  readonly caller?: string;
}

export interface TypeRelationRecordV1 {
  readonly subtype: string;
  readonly relation: "extends" | "implements" | "impl_trait";
  readonly target: string;
  readonly line: number;
}

export interface EnvRefRecordV1 {
  readonly name: string;
  readonly line: number;
}

export interface ApiRouteRecordV1 {
  readonly method: string;
  readonly path: string;
  readonly handler?: string;
  readonly line: number;
}

export interface SchemaEntityRecordV1 {
  readonly name: string;
  readonly operation: "create_table" | "alter_table" | "drop_table" | "create_index" | "k8s_kind" | "openapi_path";
  readonly line: number;
}

export interface FileIndexRecordV1 {
  readonly path: string;
  readonly language: SupportedIntelLanguageV1;
  readonly sha256: string;
  readonly byte_size: number;
  readonly is_test: boolean;
  readonly exports: readonly string[];
  readonly symbols: readonly SymbolNodeV1[];
  readonly imports: readonly ImportRecordV1[];
  readonly calls: readonly CallSiteRecordV1[];
  readonly type_relations: readonly TypeRelationRecordV1[];
  readonly env_refs: readonly EnvRefRecordV1[];
  readonly routes: readonly ApiRouteRecordV1[];
  readonly schemas: readonly SchemaEntityRecordV1[];
}

export interface ShardPointerV1 {
  readonly sha256: string;
  readonly byte_size: number;
  readonly shard_id: string;
}

export interface RepoIndexManifestV1 {
  readonly schema_version: 1;
  readonly parser_version: string;
  readonly head_sha: string | null;
  readonly indexed_files: number;
  readonly skipped_files: number;
  readonly shards: Readonly<Record<string, ShardPointerV1>>;
  readonly shard_digests: Readonly<Record<string, string>>;
}

export interface RepoIndexStatsV1 {
  readonly total_files: number;
  readonly reused_count: number;
  readonly reparsed_count: number;
  readonly removed_count: number;
  readonly poisoned_or_invalid_resets: number;
  readonly skipped_count: number;
  readonly duration_ms: number;
}

export interface RepoIndexResultV1 {
  readonly manifest: RepoIndexManifestV1;
  readonly records: readonly FileIndexRecordV1[];
  readonly stats: RepoIndexStatsV1;
}

export type GraphEdgeKindV1 =
  | "import"
  | "call"
  | "type"
  | "test"
  | "config"
  | "api_schema";

export type GraphConfidenceV1 = "EXACT" | "RESOLVED_IMPORT" | "HEURISTIC";

export interface GraphEdgeV1 {
  readonly kind: GraphEdgeKindV1;
  readonly from_file: string;
  readonly to_file: string;
  readonly from_symbol?: string;
  readonly to_symbol?: string;
  readonly detail?: string;
  readonly confidence: GraphConfidenceV1;
}

export interface FileGitHistoryV1 {
  readonly path: string;
  readonly commit_count: number;
  readonly author_count: number;
  readonly fix_commit_count: number;
  readonly fix_ratio: number;
}

export interface CoChangePairV1 {
  readonly file_a: string;
  readonly file_b: string;
  readonly cochange_count: number;
  readonly prob_b_given_a: number;
  readonly prob_a_given_b: number;
}

export interface GitHistoryIntelV1 {
  readonly commits_scanned: number;
  readonly truncated: boolean;
  readonly files: Readonly<Record<string, FileGitHistoryV1>>;
  readonly cochange_pairs: readonly CoChangePairV1[];
}

export interface ArchitecturalBoundaryRuleV1 {
  readonly id: string;
  readonly from_prefix: string;
  readonly deny_to_prefix: string;
  readonly reason?: string;
}

export interface BoundaryViolationV1 {
  readonly rule_id: string;
  readonly from_file: string;
  readonly to_file: string;
  readonly specifier: string;
  readonly reason: string;
}

export type BlastRadiusTierV1 = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface UnmodifiedCoChangeWarningV1 {
  readonly changed_file: string;
  readonly coupled_file: string;
  readonly cochange_count: number;
  readonly conditional_probability: number;
}

export interface BlastRadiusReportV1 {
  readonly changed_files: readonly string[];
  readonly blast_radius: BlastRadiusTierV1;
  readonly impacted_files: readonly string[];
  readonly impacted_tests: readonly string[];
  readonly impacted_public_exports: readonly string[];
  readonly unmodified_cochange_warnings: readonly UnmodifiedCoChangeWarningV1[];
  readonly boundary_violations: readonly BoundaryViolationV1[];
}

export interface Bm25RankedFileV1 {
  readonly path: string;
  readonly score: number;
  readonly matched_terms: readonly string[];
}

export interface ModuleClusterV1 {
  readonly cluster_id: string;
  readonly root_prefix: string;
  readonly files: readonly string[];
  readonly internal_edges: number;
}

export interface ReviewContextSliceV1 {
  readonly changed_files: readonly string[];
  readonly blast_radius: BlastRadiusReportV1;
  readonly symbol_definitions: readonly { readonly file: string; readonly name: string; readonly kind: SymbolKindV1; readonly line: number; readonly exported: boolean }[];
  readonly callers: readonly GraphEdgeV1[];
  readonly callees: readonly GraphEdgeV1[];
  readonly env_and_config_bindings: readonly { readonly file: string; readonly env_name: string; readonly line: number }[];
  readonly api_and_schema_touchpoints: readonly { readonly file: string; readonly kind: "route" | "schema"; readonly label: string; readonly line: number }[];
  readonly git_hotspots: readonly FileGitHistoryV1[];
  readonly bm25_related_files?: readonly Bm25RankedFileV1[];
  readonly module_clusters?: readonly ModuleClusterV1[];
  readonly estimated_bytes: number;
  readonly truncated: boolean;
}
