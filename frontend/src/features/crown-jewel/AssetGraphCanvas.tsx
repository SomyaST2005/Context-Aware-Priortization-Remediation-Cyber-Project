import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import cytoscape from 'cytoscape';
import type { ElementDefinition } from 'cytoscape';
import type { GraphResponse } from '../../types/api';
import { inferNodeKind } from '../graph/graphModel';
import type { Highlight } from '../graph/CytoscapeCanvas';
import type { HighlightEdge } from '../../types/crownJewel';

/**
 * Tidy, asset-level view of the security graph for the crown-jewel page.
 *
 * One box per asset, placed in network-zone lanes (left to right: external,
 * DMZ, app tier, DB tier, management). One arrow per "A can exploit B", which
 * folds the finding nodes in between into a count and a CVE label. The full
 * finding-level graph stays available on the other pages.
 */

const ZONES = ['external', 'dmz', 'app_tier', 'db_tier', 'management'];
const ZONE_LABEL: Record<string, string> = {
  external: 'EXTERNAL',
  dmz: 'DMZ',
  app_tier: 'APP TIER',
  db_tier: 'DATABASE TIER',
  management: 'MANAGEMENT',
};
const COL_GAP = 270;
const ROW_GAP = 140;

interface Underlying {
  findingId: string;
  reachEdgeId: string;
  exploitEdgeId: string;
  cve: string;
}

interface AssetEdge {
  id: string;
  source: string;
  target: string;
  items: Underlying[];
}

interface Model {
  elements: ElementDefinition[];
  edges: AssetEdge[];
  assetIds: Set<string>;
  findingAsset: Map<string, string>;
}

function buildModel(graph: GraphResponse): Model {
  const nodes = graph.elements.nodes;
  const cveByVuln = new Map<string, string>();
  const findingAsset = new Map<string, string>();
  const findingVuln = new Map<string, string>();
  const assets: Array<Record<string, unknown>> = [];

  nodes.forEach((n) => {
    const kind = inferNodeKind(n.data);
    const id = String(n.data.id);
    if (kind === 'vulnerability') cveByVuln.set(id, String(n.data.cve_id ?? id));
    else if (kind === 'finding') {
      findingAsset.set(id, String(n.data.asset_id ?? ''));
      findingVuln.set(id, String(n.data.vulnerability_id ?? ''));
    } else if (kind === 'asset') assets.push(n.data as Record<string, unknown>);
  });

  // Group assets into zone lanes.
  const lanes = new Map<string, Array<Record<string, unknown>>>();
  assets.forEach((a) => {
    const zone = String(a.network_zone ?? 'app_tier').toLowerCase();
    const key = ZONES.includes(zone) ? zone : 'app_tier';
    lanes.set(key, [...(lanes.get(key) ?? []), a]);
  });
  const usedZones = ZONES.filter((z) => lanes.has(z));

  const elements: ElementDefinition[] = [];
  const assetIds = new Set<string>();
  usedZones.forEach((zone, col) => {
    elements.push({
      data: { id: `zone:${zone}`, label: ZONE_LABEL[zone], isZone: true },
      selectable: false,
      grabbable: false,
    });
    const list = (lanes.get(zone) ?? []).sort((x, y) => String(x.name).localeCompare(String(y.name)));
    list.forEach((a, row) => {
      const id = String(a.id);
      assetIds.add(id);
      const sub = [a.ip_address, String(a.type ?? a.asset_type ?? '').replace(/_/g, ' ')].filter(Boolean).join(' · ');
      elements.push({
        data: {
          id,
          parent: `zone:${zone}`,
          label: `${a.name}\n${sub}${a.is_crown_jewel === true ? '\n★ CROWN JEWEL' : ''}`,
          isEntry: a.is_entry_point === true,
          isCrown: a.is_crown_jewel === true,
        },
        position: { x: col * COL_GAP, y: (row - (list.length - 1) / 2) * ROW_GAP },
      });
    });
  });

  // Fold  A --CAN_REACH--> finding --EXPLOITS--> B  into A -> B.
  const reachInto = new Map<string, Array<{ source: string; id: string }>>();
  graph.elements.edges.forEach((e) => {
    if (e.data.edge_type === 'CAN_REACH' && findingAsset.has(String(e.data.target))) {
      const f = String(e.data.target);
      reachInto.set(f, [...(reachInto.get(f) ?? []), { source: String(e.data.source), id: String(e.data.id) }]);
    }
  });
  const folded = new Map<string, AssetEdge>();
  graph.elements.edges.forEach((e) => {
    if (e.data.edge_type !== 'EXPLOITS' || !findingAsset.has(String(e.data.source))) return;
    const f = String(e.data.source);
    const victim = String(e.data.target);
    const cve = cveByVuln.get(findingVuln.get(f) ?? '') ?? f;
    (reachInto.get(f) ?? []).forEach((r) => {
      if (!assetIds.has(r.source) || !assetIds.has(victim) || r.source === victim) return;
      const id = `${r.source}>${victim}`;
      const entry = folded.get(id) ?? { id, source: r.source, target: victim, items: [] };
      entry.items.push({ findingId: f, reachEdgeId: r.id, exploitEdgeId: String(e.data.id), cve });
      folded.set(id, entry);
    });
  });
  const edges = [...folded.values()];
  edges.forEach((ed) =>
    elements.push({
      data: { id: ed.id, source: ed.source, target: ed.target, count: ed.items.length, label: '' },
    }),
  );
  return { elements, edges, assetIds, findingAsset };
}

interface Props {
  graph: GraphResponse;
  highlight: Highlight;
  /** Per-edge path counts for the highlighted paths (drives arrow thickness). */
  edgeInfo?: HighlightEdge[];
  /** Asset picked as crown jewel on the Crown Jewel page. */
  crownId?: string | null;
  fixIds?: string[];
  /** Node (asset or finding id) selected by the host page. */
  selectedNodeId?: string | null;
  onAssetClick?: (id: string) => void;
  /** Called with a backend edge id (the first underlying exploit edge) when an arrow is clicked. */
  onEdgeClick?: (edgeId: string) => void;
  /** Extra buttons for the top-right toolbar. */
  toolbarExtra?: ReactNode;
  height?: number;
}

const NO_EDGE_INFO: HighlightEdge[] = [];
const NO_FIX: string[] = [];

export function AssetGraphCanvas({
  graph,
  highlight,
  edgeInfo = NO_EDGE_INFO,
  crownId = null,
  fixIds = NO_FIX,
  selectedNodeId = null,
  onAssetClick,
  onEdgeClick,
  toolbarExtra,
  height = 560,
}: Props) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<cytoscape.Core | null>(null);
  const clickRef = useRef(onAssetClick);
  const edgeClickRef = useRef(onEdgeClick);
  const modelRef = useRef<Model | null>(null);
  const [version, setVersion] = useState(0);
  const model = useMemo(() => buildModel(graph), [graph]);

  useEffect(() => {
    clickRef.current = onAssetClick;
    edgeClickRef.current = onEdgeClick;
    modelRef.current = model;
  }, [onAssetClick, onEdgeClick, model]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const cy = cytoscape({
      container,
      elements: model.elements,
      layout: { name: 'preset', fit: true, padding: 40 },
      minZoom: 0.3,
      maxZoom: 2.5,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: 'node[isZone]',
          style: {
            label: 'data(label)',
            shape: 'round-rectangle',
            'background-color': '#0f1a2e',
            'background-opacity': 0.55,
            'border-width': 1,
            'border-color': '#1f2f4a',
            'border-style': 'dashed',
            padding: '26px',
            'text-valign': 'top',
            'text-halign': 'center',
            'text-margin-y': -8,
            color: '#64748b',
            'font-size': 12,
            'font-weight': 700,
            'font-family': 'Inter, system-ui, sans-serif',
            events: 'no',
          },
        },
        {
          selector: 'node[!isZone]',
          style: {
            label: 'data(label)',
            shape: 'round-rectangle',
            width: 180,
            height: 72,
            'text-wrap': 'wrap',
            'text-valign': 'center',
            'text-halign': 'center',
            'font-size': 12,
            'font-weight': 600,
            'line-height': 1.4,
            'font-family': 'Inter, system-ui, sans-serif',
            color: '#e2e8f0',
            'background-color': '#16233a',
            'border-width': 2,
            'border-color': '#3b82f6',
            'transition-property': 'opacity, border-color, background-color',
            'transition-duration': 150,
          },
        },
        { selector: 'node[?isEntry]', style: { 'border-color': '#4ade80', 'background-color': '#10281d' } },
        {
          selector: 'node[?isCrown]',
          style: { 'border-color': '#fbbf24', 'background-color': '#33270c', 'border-width': 3, color: '#fef3c7' },
        },
        { selector: 'node.picked', style: { 'border-color': '#ffffff', 'border-width': 4 } },
        {
          selector: 'node.crown',
          style: { 'border-color': '#fbbf24', 'background-color': '#33270c', 'border-width': 4, color: '#fef3c7' },
        },
        {
          selector: 'node.fix',
          style: { 'border-color': '#34d399', 'border-style': 'dashed', 'border-width': 4, 'background-color': '#0d2a22' },
        },
        { selector: 'node.dim', style: { opacity: 0.3 } },
        {
          selector: 'edge',
          style: {
            width: 1.5,
            'curve-style': 'bezier',
            'control-point-step-size': 46,
            'line-color': '#475569',
            'target-arrow-color': '#475569',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 1,
            opacity: 0.18,
            label: '',
            'font-size': 11,
            'font-weight': 600,
            color: '#cffafe',
            'text-background-color': '#0b1220',
            'text-background-opacity': 0.95,
            'text-background-padding': '3px',
            'text-background-shape': 'roundrectangle',
            'text-rotation': 'autorotate',
            'z-index': 1,
          },
        },
        { selector: 'edge.quiet', style: { opacity: 0.03 } },
        {
          selector: 'edge.hot',
          style: {
            'line-color': '#22d3ee',
            'target-arrow-color': '#22d3ee',
            width: 'data(thickness)',
            opacity: 'data(strength)' as unknown as number,
            'z-index': 20,
          },
        },
        {
          selector: 'edge.best',
          style: {
            'line-color': '#facc15',
            'target-arrow-color': '#facc15',
            width: 7,
            opacity: 1,
            'z-index': 40,
          },
        },
        {
          selector: 'edge.hot.best, edge.hot.show',
          style: { label: 'data(label)' },
        },
        { selector: 'edge.show', style: { opacity: 1, 'z-index': 50 } },
      ],
    });
    cy.on('tap', 'node[!isZone]', (evt) => clickRef.current?.(evt.target.id()));
    cy.on('tap', 'edge', (evt) => {
      const ed = modelRef.current?.edges.find((x) => x.id === evt.target.id());
      if (ed && ed.items.length > 0) edgeClickRef.current?.(ed.items[0].exploitEdgeId);
    });
    cy.on('mouseover', 'edge', (evt) => evt.target.addClass('show'));
    cy.on('mouseout', 'edge', (evt) => evt.target.removeClass('show'));
    cyRef.current = cy;
    setVersion((v) => v + 1);
    return () => {
      cyRef.current = null;
      cy.destroy();
    };
  }, [model]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      cyRef.current?.resize();
      cyRef.current?.fit(undefined, 40);
    });
    ro.observe(container);
    return () => ro.disconnect();
  }, []);

  // Highlighting. Supports three kinds of highlight coming from the different pages:
  //  1. path highlights (edge ids, optionally with per-edge counts),
  //  2. finding highlights (finding node ids),
  //  3. asset-only highlights (blast radius): arrows between highlighted assets.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    const info = new Map(edgeInfo.map((e) => [e.edge_id, e]));
    const edgeMode = highlight.edges.size > 0 || info.size > 0;
    const hasFinding = [...highlight.nodes].some((n) => model.findingAsset.has(n));
    const active = edgeMode || highlight.nodes.size > 0;
    const hasEdge = (id: string) => (info.size > 0 ? info.has(id) : highlight.edges.has(id));

    const weights = new Map<string, { w: number; best: boolean; cve: string; n: number }>();
    const litAssets = new Set<string>();
    model.edges.forEach((ed) => {
      let w = 0;
      let best = false;
      let n = 0;
      let cve = '';
      ed.items.forEach((it) => {
        let live: boolean;
        if (edgeMode) live = hasEdge(it.reachEdgeId) && hasEdge(it.exploitEdgeId);
        else if (hasFinding) live = highlight.nodes.has(it.findingId);
        else live = highlight.nodes.has(ed.source) && highlight.nodes.has(ed.target);
        if (!live) return;
        const ex = info.get(it.exploitEdgeId);
        w += ex ? ex.path_count : 1;
        n += 1;
        if (!cve || ex?.on_best_path) cve = it.cve;
        if (ex?.on_best_path && info.get(it.reachEdgeId)?.on_best_path) best = true;
      });
      if (n > 0) {
        weights.set(ed.id, { w, best, cve, n });
        litAssets.add(ed.source);
        litAssets.add(ed.target);
      }
    });
    const maxW = Math.max(1, ...[...weights.values()].map((x) => x.w));
    const picked = selectedNodeId ? (model.findingAsset.get(selectedNodeId) ?? selectedNodeId) : null;
    cy.batch(() => {
      cy.elements().removeClass('hot quiet dim crown fix best show picked');
      model.edges.forEach((ed) => {
        const el = cy.getElementById(ed.id);
        if (el.empty()) return;
        const hit = weights.get(ed.id);
        if (hit) {
          const share = hit.w / maxW;
          el.data('label', hit.n > 1 ? `${hit.cve} +${hit.n - 1}` : hit.cve);
          el.data('thickness', 1.5 + 4.5 * share);
          el.data('strength', 0.3 + 0.7 * share);
          el.addClass('hot');
          if (hit.best) el.addClass('best');
        } else if (active) {
          el.addClass('quiet');
        }
      });
      if (active) {
        model.assetIds.forEach((id) => {
          const owns = [...highlight.nodes].some((n) => model.findingAsset.get(n) === id);
          if (!highlight.nodes.has(id) && !litAssets.has(id) && !owns) cy.getElementById(id).addClass('dim');
        });
      }
      if (crownId) cy.getElementById(crownId).removeClass('dim').addClass('crown');
      fixIds.forEach((id) => cy.getElementById(id).removeClass('dim').addClass('fix'));
      if (picked && model.assetIds.has(picked)) cy.getElementById(picked).removeClass('dim').addClass('picked');
    });
  }, [model, version, highlight, edgeInfo, crownId, fixIds, selectedNodeId]);

  const btn =
    'px-2.5 h-8 text-xs font-medium rounded-md text-[var(--color-text-secondary)] hover:text-[var(--color-text-primary)] hover:bg-[var(--color-bg-tertiary)]';
  return (
    <div className="relative overflow-hidden rounded-xl border border-[var(--color-border-primary)] bg-[var(--color-bg-primary)]">
      <div
        ref={containerRef}
        style={{
          height,
          backgroundImage: 'radial-gradient(circle, rgba(148,163,184,0.14) 1px, transparent 1px)',
          backgroundSize: '22px 22px',
        }}
        className="w-full"
        role="img"
        aria-label="Asset attack graph"
      />
      <div className="absolute top-3 right-3 flex items-center gap-0.5 p-1 rounded-lg bg-[var(--color-bg-secondary)]/90 border border-[var(--color-border-primary)]">
        {toolbarExtra}
        <button type="button" className={btn} onClick={() => cyRef.current?.fit(undefined, 40)}>Fit</button>
      </div>
      <div className="absolute bottom-3 left-3 flex flex-wrap items-center gap-x-4 gap-y-1 px-3 py-2 rounded-lg bg-[var(--color-bg-secondary)]/90 border border-[var(--color-border-primary)] text-xs text-[var(--color-text-secondary)]">
        <span className="flex items-center gap-1.5"><span className="w-3 h-3 rounded-[4px] border-2 border-[#4ade80] bg-[#10281d]" />Entry point</span>
        <span className="flex items-center gap-1.5"><span className="w-3 h-3 rounded-[4px] border-2 border-[#fbbf24] bg-[#33270c]" />Crown jewel</span>
        <span className="flex items-center gap-1.5"><span className="w-3 h-3 rounded-[4px] border-2 border-dashed border-[#34d399] bg-[#0d2a22]" />To remediate</span>
        <span className="flex items-center gap-1.5"><span className="w-4 h-1 bg-[#facc15]" />Most likely path</span>
        <span className="flex items-center gap-1.5"><span className="w-4 h-0.5 bg-[#22d3ee]" />Highlighted (hover an arrow for its CVE)</span>
      </div>
    </div>
  );
}
