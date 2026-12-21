import { useEffect, useMemo, useState } from 'react';
import { useScenario } from '../../context/ScenarioContext';
import { api } from '../../services/api';
import { crownJewelApi, errorMessage } from '../../services/crownJewelApi';
import type {
  CrownPathsResult,
  RankingRow,
  RemediationImpact,
  RemediationRanking,
} from '../../types/crownJewel';
import { Badge, Button, Card, CardBody, CardHeader, Input, PageHeader, StatCard } from '../../components/ui';
import { EmptyState, ErrorState, PageLoading } from '../../components/ui';
import { useScenarioGraph } from '../graph/useScenarioGraph';
import { EMPTY_HIGHLIGHT, type Highlight } from '../graph/CytoscapeCanvas';
import { AssetGraphCanvas } from './AssetGraphCanvas';
import { inferNodeKind } from '../graph/graphModel';

type Mode = 'attack' | 'remediate';

function pct(p: number | null | undefined): string {
  return p === null || p === undefined ? '-' : `${(p * 100).toFixed(1)}%`;
}

function toHighlight(result: CrownPathsResult | null): Highlight {
  if (!result || result.path_count === 0) return EMPTY_HIGHLIGHT;
  return {
    nodes: new Set(result.highlight.nodes.map((n) => n.node_id)),
    edges: new Set(result.highlight.edges.map((e) => e.edge_id)),
  };
}

export function CrownJewelPage() {
  const { selectedScenario, setSelectedScenario, refreshScenarios } = useScenario();
  const scenarioId = selectedScenario?.id;
  const { data: graph, isLoading: graphLoading, error: graphError, retry: retryGraph } = useScenarioGraph(scenarioId);

  // Import panel
  const [importName, setImportName] = useState('Imported network');
  const [hostXml, setHostXml] = useState<{ name: string; text: string } | null>(null);
  const [vulnReport, setVulnReport] = useState<{ name: string; text: string } | null>(null);
  const [importing, setImporting] = useState(false);
  const [importMsg, setImportMsg] = useState<string | null>(null);
  const [importErr, setImportErr] = useState<string | null>(null);

  // Analysis
  const [mode, setMode] = useState<Mode>('attack');
  const [crownId, setCrownId] = useState<string | null>(null);
  const [attack, setAttack] = useState<CrownPathsResult | null>(null);
  const [ranking, setRanking] = useState<RemediationRanking | null>(null);
  const [remediate, setRemediate] = useState<string[]>([]);
  const [impact, setImpact] = useState<RemediationImpact | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const assetNames = useMemo(() => {
    const map = new Map<string, string>();
    graph?.elements.nodes.forEach((n) => {
      if (inferNodeKind(n.data) === 'asset') map.set(String(n.data.id), String(n.data.name ?? n.data.id));
    });
    return map;
  }, [graph]);
  const nameOf = (id: string) => assetNames.get(id) ?? id;
  const savedCrown = useMemo(
    () =>
      (graph?.elements.nodes ?? [])
        .filter((n) => inferNodeKind(n.data) === 'asset' && n.data.is_crown_jewel === true)
        .map((n) => String(n.data.name ?? n.data.id)),
    [graph],
  );

  useEffect(() => {
    setCrownId(null);
    setAttack(null);
    setRanking(null);
    setRemediate([]);
    setImpact(null);
    setError(null);
    setActionMsg(null);
  }, [scenarioId]);

  // Attack paths for the chosen crown jewel.
  useEffect(() => {
    if (!scenarioId || !crownId) {
      setAttack(null);
      return;
    }
    let cancelled = false;
    setBusy(true);
    setError(null);
    crownJewelApi
      .attackPaths(scenarioId, crownId)
      .then((r) => !cancelled && setAttack(r))
      .catch((e) => !cancelled && setError(errorMessage(e)))
      .finally(() => !cancelled && setBusy(false));
    return () => {
      cancelled = true;
    };
  }, [scenarioId, crownId]);

  // Ranking is only needed in Remediate mode.
  useEffect(() => {
    if (!scenarioId || !crownId || mode !== 'remediate') return;
    let cancelled = false;
    setRanking(null);
    crownJewelApi
      .remediationRanking(scenarioId, crownId)
      .then((r) => !cancelled && setRanking(r))
      .catch((e) => !cancelled && setError(errorMessage(e)));
    return () => {
      cancelled = true;
    };
  }, [scenarioId, crownId, mode]);

  // Impact of the assets chosen for remediation.
  useEffect(() => {
    if (!scenarioId || !crownId || mode !== 'remediate' || remediate.length === 0) {
      setImpact(null);
      return;
    }
    let cancelled = false;
    setBusy(true);
    crownJewelApi
      .remediationImpact(scenarioId, crownId, remediate)
      .then((r) => !cancelled && setImpact(r))
      .catch((e) => !cancelled && setError(errorMessage(e)))
      .finally(() => !cancelled && setBusy(false));
    return () => {
      cancelled = true;
    };
  }, [scenarioId, crownId, mode, remediate]);

  const runImport = async () => {
    if (!hostXml) return;
    setImporting(true);
    setImportErr(null);
    setImportMsg(null);
    try {
      const hosts = await crownJewelApi.importHosts(importName.trim() || 'Imported network', hostXml.text);
      const id = hosts.scenario_id;
      let message = `Imported ${hosts.hosts_imported} hosts (${hosts.services_imported} open services).`;
      if (vulnReport) {
        const v = await crownJewelApi.importVulnerabilities(id, vulnReport.text);
        message += ` ${v.findings_created} findings from ${v.records_in_report} records.`;
        if (v.unmatched_hosts.length) message += ` ${v.unmatched_hosts.length} unknown host(s) skipped.`;
      }
      const g = await crownJewelApi.generateGraph(id);
      message += ` Graph built: ${g.edges_created} edges.`;
      await crownJewelApi.generateActions(id);
      await refreshScenarios();
      setSelectedScenario(await api.scenarios.get(id));
      setImportMsg(message);
    } catch (e) {
      setImportErr(errorMessage(e));
    } finally {
      setImporting(false);
    }
  };

  const readFile = async (file: File | undefined, set: (v: { name: string; text: string } | null) => void) => {
    set(file ? { name: file.name, text: await file.text() } : null);
  };

  const onNodeSelect = (id: string | null) => {
    if (!id || !assetNames.has(id)) return;
    if (mode === 'attack') {
      setCrownId((cur) => (cur === id ? null : id));
      setRemediate([]);
    } else if (!crownId) {
      setError('Pick the crown jewel first (switch to Attack mode and click an asset).');
    } else {
      setRemediate((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));
    }
  };

  const changeMode = (m: Mode) => {
    setMode(m);
    setError(null);
    if (m === 'attack') setRemediate([]);
  };

  const runAction = async (fn: () => Promise<string>) => {
    setActionMsg(null);
    setError(null);
    try {
      setActionMsg(await fn());
    } catch (e) {
      setError(errorMessage(e));
    }
  };

  const shown: CrownPathsResult | null = mode === 'remediate' && impact ? impact.remaining : attack;
  const highlight = toHighlight(shown);
  const topFindings = (shown?.findings_on_paths ?? []).slice(0, 6);

  const importPanel = (
    <Card>
      <CardHeader><h2 className="section-title">1. Import your network</h2></CardHeader>
      <CardBody>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-end">
          <Input label="Scenario name" value={importName} onChange={(e) => setImportName(e.target.value)} />
          <label className="text-sm text-[var(--color-text-secondary)]">
            <span className="block mb-1">Nmap host discovery (XML)</span>
            <input type="file" accept=".xml,text/xml" onChange={(e) => readFile(e.target.files?.[0], setHostXml)} />
          </label>
          <label className="text-sm text-[var(--color-text-secondary)]">
            <span className="block mb-1">Vulnerability report (JSON or CSV)</span>
            <input type="file" accept=".json,.csv" onChange={(e) => readFile(e.target.files?.[0], setVulnReport)} />
          </label>
          <Button onClick={runImport} loading={importing} disabled={!hostXml}>Import and build graph</Button>
        </div>
        {importMsg && <p className="mt-3 text-sm text-[var(--color-success)]">{importMsg}</p>}
        {importErr && <p className="mt-3 text-sm text-[var(--color-danger)]">{importErr}</p>}
      </CardBody>
    </Card>
  );

  if (!selectedScenario) {
    return (
      <div className="space-y-6">
        <PageHeader title="Crown Jewel Analysis" description="Import a scan, pick a crown jewel, and see how attackers can reach it." />
        {importPanel}
        <Card><CardBody><EmptyState title="No Scenario Selected" description="Import a network above, or select a scenario from the header." /></CardBody></Card>
      </div>
    );
  }

  const rankingRows: RankingRow[] = ranking?.assets ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Crown Jewel Analysis"
        description="Click an asset to choose your crown jewel and highlight every attack path to it. Switch to Remediate to see what fixing an asset would change."
        actions={
          <div className="inline-flex rounded-lg border border-[var(--color-border-primary)] overflow-hidden" role="group" aria-label="Mode">
            {(['attack', 'remediate'] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                onClick={() => changeMode(m)}
                className={`px-4 py-2 text-sm font-medium ${mode === m ? 'bg-[var(--color-accent)] text-[var(--color-bg-primary)]' : 'bg-[var(--color-bg-secondary)] text-[var(--color-text-secondary)]'}`}
              >
                {m === 'attack' ? 'Attack' : 'Remediate'}
              </button>
            ))}
          </div>
        }
      />

      {importPanel}

      {error && <p className="text-sm text-[var(--color-danger)]" role="alert">{error}</p>}
      {actionMsg && <p className="text-sm text-[var(--color-success)]">{actionMsg}</p>}

      {graphLoading ? (
        <PageLoading message="Loading security graph..." />
      ) : graphError || !graph ? (
        <Card><CardBody><ErrorState title="Failed to Load Graph" description={graphError ?? 'Unknown error'} action={<Button onClick={retryGraph}>Retry</Button>} /></CardBody></Card>
      ) : (
        <div className="space-y-6">
          <Card>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="section-title">
                  {mode === 'attack' ? '2. Click an asset to make it the crown jewel' : '3. Click assets to remediate'}
                </h2>
                <Badge variant={savedCrown.length ? 'warning' : 'default'}>
                  {savedCrown.length ? `Saved crown jewel: ${savedCrown.join(', ')}` : 'No crown jewel saved'}
                </Badge>
              </div>
            </CardHeader>
            <CardBody>
              <AssetGraphCanvas
                graph={graph}
                highlight={highlight}
                edgeInfo={shown?.highlight.edges ?? []}
                crownId={crownId}
                fixIds={mode === 'remediate' ? remediate : []}
                onAssetClick={onNodeSelect}
                height={600}
              />
              {crownId && (
                <div className="mt-4 flex flex-wrap items-center gap-2 text-sm">
                  <Badge variant="warning">Crown jewel: {nameOf(crownId)}</Badge>
                  {mode === 'remediate' && remediate.map((id) => (
                    <Badge key={id} variant="success">Fix {nameOf(id)}</Badge>
                  ))}
                  <span className="flex-1" />
                  <Button size="sm" variant="secondary" onClick={() => runAction(async () => {
                    await crownJewelApi.applyCrownJewel(selectedScenario.id, crownId);
                    retryGraph();
                    return `${nameOf(crownId)} saved as the crown jewel. Other pages now use it.`;
                  })}>Save as crown jewel</Button>
                  <Button size="sm" variant="ghost" onClick={() => runAction(async () => {
                    await crownJewelApi.clearCrownJewel(selectedScenario.id);
                    retryGraph();
                    return 'Saved crown jewel cleared.';
                  })}>Clear saved</Button>
                </div>
              )}
            </CardBody>
          </Card>

          <div className="space-y-4">
            {!crownId ? (
              <Card><CardBody><EmptyState title="No crown jewel selected" description="Click an asset on the graph. The attack paths that lead to it light up." /></CardBody></Card>
            ) : (
              <>
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                  <StatCard
                    label="Attack paths"
                    value={busy && !shown ? '…' : shown?.path_count ?? 0}
                    hint={mode === 'remediate' && impact ? `of ${impact.paths_before} before` : shown?.truncated ? 'sampled' : undefined}
                    tone="danger"
                  />
                  <StatCard
                    label="Easiest path"
                    value={pct(shown?.best_path?.total_probability)}
                    hint={shown?.best_path ? `${shown.best_path.hop_count} hops` : 'none'}
                    tone="warning"
                  />
                  <StatCard
                    label="Entry points used"
                    value={shown?.entry_points_with_paths.length ?? 0}
                    hint={(shown?.entry_points_with_paths ?? []).map(nameOf).join(', ') || 'none'}
                    tone="accent"
                  />
                  <StatCard
                    label="Vulnerabilities used"
                    value={shown?.findings_on_paths.length ?? 0}
                    hint="across all paths"
                    tone="neutral"
                  />
                </div>
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
                  <div className="space-y-4">
                {mode === 'remediate' && (
                  <Card>
                    <CardHeader><h2 className="section-title">What-if result</h2></CardHeader>
                    <CardBody>
                      {!impact ? (
                        <p className="text-sm text-[var(--color-text-secondary)]">Click one or more assets on the graph (or a row below) to see the effect of fixing them.</p>
                      ) : (
                        <div className="space-y-2 text-sm">
                          <p className={impact.all_paths_eliminated ? 'text-[var(--color-success)] font-medium' : ''}>{impact.explanation}</p>
                          <p className="text-[var(--color-text-secondary)]">
                            Easy paths removed: {impact.easy_paths_eliminated} of {impact.easy_paths_before}.
                            Best path odds {pct(impact.cheapest_path_before?.probability)} to {pct(impact.cheapest_path_after?.probability)}.
                          </p>
                          {!impact.counts_exact && <p className="text-xs text-[var(--color-text-muted)]">Counts are a sample (many paths).</p>}
                        </div>
                      )}
                    </CardBody>
                  </Card>
                )}

                <Card>
                  <CardHeader><h2 className="section-title">Vulnerabilities used by the paths</h2></CardHeader>
                  <CardBody>
                    {topFindings.length === 0 ? (
                      <p className="text-sm text-[var(--color-text-secondary)]">No attack path reaches this asset.</p>
                    ) : (
                      <ul className="space-y-2 text-sm">
                        {topFindings.map((f) => (
                          <li key={f.finding_id} className="flex items-center justify-between gap-2">
                            <span className="min-w-0 truncate">{f.cve_id ?? f.finding_id} on {nameOf(f.asset_id)}</span>
                            <span className="flex items-center gap-2 shrink-0">
                              {f.known_exploited && <Badge variant="critical">exploited</Badge>}
                              <span className="text-[var(--color-text-muted)]">{f.path_count} paths</span>
                            </span>
                          </li>
                        ))}
                      </ul>
                    )}
                    <div className="mt-4">
                      <Button size="sm" variant="ghost" onClick={() => runAction(async () => {
                        const r = await crownJewelApi.generateActions(selectedScenario.id);
                        return `${r.actions_total} remediation actions available for Simulation and Optimization.`;
                      })}>Prepare remediation actions</Button>
                    </div>
                  </CardBody>
                </Card>
                  </div>
                {mode === 'remediate' && (
                  <Card>
                    <CardHeader><h2 className="section-title">Fix priority</h2></CardHeader>
                    <CardBody>
                      {!ranking ? (
                        <p className="text-sm text-[var(--color-text-secondary)]">Calculating…</p>
                      ) : (
                        <div className="table-container max-h-[320px] overflow-y-auto">
                          <table className="table">
                            <thead><tr><th>#</th><th>Asset</th><th>Paths removed</th><th>Easy</th></tr></thead>
                            <tbody>
                              {rankingRows.map((r) => (
                                <tr
                                  key={r.id}
                                  className={`cursor-pointer ${remediate.includes(r.id) ? 'row-selected' : ''}`}
                                  onClick={() => setRemediate((cur) => cur.includes(r.id) ? cur.filter((x) => x !== r.id) : [...cur, r.id])}
                                  title={r.explanation}
                                >
                                  <td>{r.rank}</td>
                                  <td>{nameOf(r.id)}</td>
                                  <td>{r.all_paths_eliminated ? 'all' : r.no_effect ? '0' : `${r.paths_eliminated} / ${ranking.paths_before}`}</td>
                                  <td>{r.easy_paths_eliminated}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </CardBody>
                  </Card>
                )}

                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
