// Types for the scan-import / crown-jewel workflow endpoints.

export interface HostImportResult {
  scenario_id: string;
  name: string;
  hosts_total: number;
  hosts_imported: number;
  hosts_down_skipped: number;
  services_imported: number;
}

export interface VulnImportResult {
  scenario_id: string;
  records_in_report: number;
  vulnerabilities_created: number;
  findings_created: number;
  duplicate_findings_skipped: number;
  unmatched_hosts: string[];
  port_warnings: string[];
}

export interface GraphGenerationResult {
  scenario_id: string;
  assets: number;
  findings: number;
  edges_created: number;
  reach_edges: number;
  exploit_edges: number;
  entry_points: string[];
}

export interface CrownPath {
  id: string;
  entry_point: string;
  crown_jewel: string;
  nodes: string[];
  edges: string[];
  hop_count: number;
  total_traversal_cost: number;
  total_probability: number;
  findings: string[];
  min_exploit_probability: number | null;
}

export interface HighlightEdge {
  edge_id: string;
  source: string;
  target: string;
  edge_type: string;
  path_count: number;
  on_best_path: boolean;
}

export interface HighlightNode {
  node_id: string;
  type: string;
  name?: string | null;
  path_count: number;
  is_entry_point: boolean;
  is_crown_jewel: boolean;
}

export interface FindingOnPaths {
  finding_id: string;
  asset_id: string;
  port: number | null;
  cve_id: string | null;
  title: string | null;
  cvss_score: number | null;
  known_exploited: boolean | null;
  path_count: number;
}

export interface CrownPathsResult {
  crown_jewel: string;
  entry_points_with_paths: string[];
  path_count: number;
  truncated: boolean;
  best_path: CrownPath | null;
  paths: CrownPath[];
  highlight: { nodes: HighlightNode[]; edges: HighlightEdge[] };
  findings_on_paths: FindingOnPaths[];
}

export interface PathSummary {
  cost: number;
  probability: number;
}

export interface RemediationImpact {
  crown_jewel: string;
  removed_findings: string[];
  paths_before: number;
  paths_after: number;
  paths_eliminated: number;
  easy_paths_before: number;
  easy_paths_eliminated: number;
  all_paths_eliminated: boolean;
  still_reachable: boolean;
  counts_exact: boolean;
  cheapest_path_before: PathSummary | null;
  cheapest_path_after: PathSummary | null;
  explanation: string;
  remaining: CrownPathsResult;
}

export interface RankingRow {
  id: string;
  label: string;
  kind: 'asset' | 'finding';
  rank: number;
  findings_to_fix: number;
  paths_eliminated: number;
  paths_after: number;
  easy_paths_eliminated: number;
  all_paths_eliminated: boolean;
  no_effect: boolean;
  explanation: string;
  asset_id?: string;
}

export interface RemediationRanking {
  crown_jewel: string;
  paths_before: number;
  counts_exact: boolean;
  assets: RankingRow[];
  findings: RankingRow[];
}
