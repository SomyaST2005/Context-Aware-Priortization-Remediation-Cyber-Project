// Client for the scan-import and crown-jewel endpoints (additive to services/api.ts).
import type {
  CrownPathsResult,
  GraphGenerationResult,
  HostImportResult,
  RemediationImpact,
  RemediationRanking,
  VulnImportResult,
} from '../types/crownJewel';

const BASE = import.meta.env.VITE_API_BASE_URL || '';

/** Turn any thrown value (our API errors are plain objects) into readable text. */
export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err && typeof err === 'object' && 'detail' in err) {
    const detail = (err as { detail: unknown }).detail;
    if (typeof detail === 'string') return detail;
    if (detail && typeof detail === 'object') {
      const d = detail as { message?: string; errors?: string[] };
      return [d.message, ...(d.errors ?? []).slice(0, 5)].filter(Boolean).join(' - ') || JSON.stringify(detail);
    }
  }
  return 'Request failed';
}

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${BASE}${url}`, init);
  if (!response.ok) {
    let detail: unknown = `HTTP ${response.status}: ${response.statusText}`;
    try {
      const body = await response.json();
      if (body?.detail !== undefined) detail = body.detail;
    } catch {
      // keep default detail
    }
    throw { status: response.status, detail };
  }
  return response.json() as Promise<T>;
}

const sid = encodeURIComponent;

export const crownJewelApi = {
  importHosts: (name: string, xml: string) =>
    request<HostImportResult>(`/api/import/nmap-hosts?name=${encodeURIComponent(name)}`, {
      method: 'POST',
      body: xml,
    }),
  importVulnerabilities: (scenarioId: string, report: string) =>
    request<VulnImportResult>(`/api/scenarios/${sid(scenarioId)}/import/vulnerabilities`, {
      method: 'POST',
      body: report,
    }),
  generateGraph: (scenarioId: string) =>
    request<GraphGenerationResult>(`/api/scenarios/${sid(scenarioId)}/generate-graph`, { method: 'POST' }),
  generateActions: (scenarioId: string) =>
    request<{ actions_created: number; actions_total: number }>(
      `/api/scenarios/${sid(scenarioId)}/generate-remediation-actions`,
      { method: 'POST' },
    ),
  attackPaths: (scenarioId: string, assetId: string) =>
    request<CrownPathsResult>(`/api/scenarios/${sid(scenarioId)}/crown-jewel/${sid(assetId)}/attack-paths`),
  remediationImpact: (scenarioId: string, assetId: string, remediateAssets: string[]) => {
    const q = remediateAssets.map((a) => `remediate_asset=${encodeURIComponent(a)}`).join('&');
    return request<RemediationImpact>(
      `/api/scenarios/${sid(scenarioId)}/crown-jewel/${sid(assetId)}/remediation-impact?${q}`,
    );
  },
  remediationRanking: (scenarioId: string, assetId: string) =>
    request<RemediationRanking>(`/api/scenarios/${sid(scenarioId)}/crown-jewel/${sid(assetId)}/remediation-ranking`),
  applyCrownJewel: (scenarioId: string, assetId: string) =>
    request<{ crown_jewel: string }>(`/api/scenarios/${sid(scenarioId)}/crown-jewel/${sid(assetId)}/apply`, {
      method: 'POST',
    }),
  clearCrownJewel: (scenarioId: string) =>
    request<{ cleared: number }>(`/api/scenarios/${sid(scenarioId)}/crown-jewel`, { method: 'DELETE' }),
};
