import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowUpRight, Network, Search, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { IndicatorExplorerResponse, InvestigationSummary } from "../types/api";
import {
  ClassificationBadge,
  EmptyState,
  ErrorState,
  LoadingState,
  RiskBadge,
} from "../components/StateViews";

export const ThreatExplorer: React.FC = () => {
  const [search, setSearch] = useState("");
  const [indicatorType, setIndicatorType] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [mlLabel, setMlLabel] = useState("");
  const [data, setData] = useState<IndicatorExplorerResponse | null>(null);
  const [cases, setCases] = useState<InvestigationSummary[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([
      api.listIndicators({
        indicator_type: indicatorType || undefined,
        risk_level: riskLevel || undefined,
        ml_label: mlLabel || undefined,
        search: search || undefined,
      }),
      api.listInvestigations({
        risk_level: riskLevel || undefined,
        ml_label: mlLabel || undefined,
        search: search || undefined,
      }),
    ])
      .then(([indRes, invRes]) => {
        setData(indRes);
        setCases(invRes.items);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load Threat Explorer"))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, [indicatorType, riskLevel, mlLabel]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    load();
  };

  const handleDeleteCase = async (id: number) => {
    try {
      await api.deleteInvestigation(id);
      load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete case");
    }
  };

  // Compute deterministic bipartite / radial SVG coordinates for real local graph nodes
  const graph = data?.graph;
  const caseNodes = (graph?.nodes || []).filter((n) => n.kind === "investigation");
  const indNodes = (graph?.nodes || []).filter((n) => n.kind !== "investigation").slice(0, 16);
  const visibleNodeIds = new Set([...caseNodes.map((n) => n.id), ...indNodes.map((n) => n.id)]);
  const visibleEdges = (graph?.edges || []).filter(
    (e) => visibleNodeIds.has(e.source) && visibleNodeIds.has(e.target)
  );

  const positions: Record<string, { x: number; y: number }> = {};
  caseNodes.slice(0, 12).forEach((n, i) => {
    positions[n.id] = { x: 140, y: 45 + i * 36 };
  });
  indNodes.forEach((n, i) => {
    positions[n.id] = { x: 540, y: 36 + i * 28 };
  });
  const svgHeight = Math.max(260, Math.max(caseNodes.slice(0, 12).length * 36, indNodes.length * 28) + 60);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">
          Threat Intelligence Explorer
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Search extracted indicators, filter persisted investigations, and inspect real database relationships with clear provenance.
        </p>
      </div>

      {/* Filters */}
      <form onSubmit={handleSearchSubmit} className="vt-panel p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <div className="lg:col-span-2 flex gap-2">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search indicator, domain, or VT case ref..."
            className="vt-input text-xs"
          />
          <button type="submit" className="vt-btn-primary text-xs shrink-0">
            <Search className="w-3.5 h-3.5" />
            Search
          </button>
        </div>

        <select
          value={indicatorType}
          onChange={(e) => setIndicatorType(e.target.value)}
          className="vt-input text-xs"
        >
          <option value="">All Indicator Types</option>
          <option value="url">URL</option>
          <option value="domain">Domain</option>
          <option value="ip">IP Address</option>
          <option value="email_address">Email Address</option>
          <option value="attachment_meta">Attachment Meta</option>
        </select>

        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          className="vt-input text-xs"
        >
          <option value="">All Risk Levels</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Informational">Informational</option>
        </select>

        <select
          value={mlLabel}
          onChange={(e) => setMlLabel(e.target.value)}
          className="vt-input text-xs"
        >
          <option value="">All Classifications</option>
          <option value="phishing">Phishing</option>
          <option value="legitimate">Legitimate</option>
          <option value="unknown">Unknown / Heuristic-only</option>
        </select>
      </form>

      {loading && <LoadingState message="Querying local threat indicator store..." />}
      {error && <ErrorState message={error} onRetry={load} />}

      {!loading && !error && data && data.indicators.length === 0 && cases.length === 0 ? (
        <EmptyState
          title="No Matching Indicators or Investigations"
          description="Try clearing filters or analyze a URL or email to populate the local indicator graph."
        />
      ) : null}

      {!loading && !error && data && data.indicators.length > 0 && (
        <>
          {/* Relationship Graph */}
          {visibleEdges.length > 0 && (
            <div className="vt-panel p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                  <Network className="w-4 h-4 text-cyan-400" />
                  Local Investigation &harr; Indicator Relationship Graph
                </h2>
                <span className="text-[11px] font-mono text-slate-400">
                  {caseNodes.length} case(s) &bull; {indNodes.length} indicator(s) &bull; {visibleEdges.length} link(s)
                </span>
              </div>
              <div className="overflow-x-auto bg-[#070d18] border border-slate-800/80 rounded-lg p-2">
                <svg width="780" height={svgHeight} className="mx-auto">
                  {visibleEdges.map((e, i) => {
                    const s = positions[e.source];
                    const t = positions[e.target];
                    if (!s || !t) return null;
                    const active = selectedNodeId === e.source || selectedNodeId === e.target;
                    return (
                      <line
                        key={i}
                        x1={s.x}
                        y1={s.y}
                        x2={t.x}
                        y2={t.y}
                        stroke={active ? "#38bdf8" : "#1e2d4a"}
                        strokeWidth={active ? 2 : 1}
                        strokeOpacity={active ? 0.95 : 0.7}
                      />
                    );
                  })}

                  {caseNodes.slice(0, 12).map((n) => {
                    const p = positions[n.id];
                    if (!p) return null;
                    return (
                      <g
                        key={n.id}
                        className="cursor-pointer"
                        onClick={() => setSelectedNodeId(n.id === selectedNodeId ? null : n.id)}
                      >
                        <circle
                          cx={p.x}
                          cy={p.y}
                          r={7}
                          fill="#0ea5e9"
                          stroke="#bae6fd"
                          strokeWidth={selectedNodeId === n.id ? 2.5 : 1}
                        />
                        <text x={p.x - 14} y={p.y + 4} textAnchor="end" fill="#cbd5e1" fontSize="11" fontFamily="monospace">
                          {n.label}
                        </text>
                      </g>
                    );
                  })}

                  {indNodes.map((n) => {
                    const p = positions[n.id];
                    if (!p) return null;
                    const fill =
                      n.kind === "domain" ? "#a78bfa" : n.kind === "url" ? "#fbbf24" : "#34d399";
                    return (
                      <g
                        key={n.id}
                        className="cursor-pointer"
                        onClick={() => setSelectedNodeId(n.id === selectedNodeId ? null : n.id)}
                      >
                        <circle
                          cx={p.x}
                          cy={p.y}
                          r={6}
                          fill={fill}
                          stroke="#0f172a"
                          strokeWidth={1.5}
                        />
                        <text x={p.x + 12} y={p.y + 4} fill="#94a3b8" fontSize="10.5" fontFamily="monospace">
                          [{n.kind}] {n.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>
            </div>
          )}

          {/* Indicators Table */}
          <div className="vt-panel p-5 space-y-3 overflow-x-auto">
            <h2 className="text-sm font-semibold text-slate-200">
              Extracted Indicators ({data.indicators.length})
            </h2>
            <table className="w-full text-left text-xs">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="pb-2.5">Type</th>
                  <th className="pb-2.5">Normalized Indicator</th>
                  <th className="pb-2.5">Case</th>
                  <th className="pb-2.5">Provenance</th>
                  <th className="pb-2.5">ML Label</th>
                  <th className="pb-2.5">Case Risk</th>
                  <th className="pb-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {data.indicators.map((ind) => (
                  <tr key={ind.id} className="hover:bg-slate-800/25">
                    <td className="py-2.5 font-mono text-cyan-300 uppercase text-[11px]">
                      {ind.indicator_type}
                    </td>
                    <td className="py-2.5 font-mono text-slate-200 max-w-[260px] truncate" title={ind.value}>
                      {ind.normalized_value}
                    </td>
                    <td className="py-2.5 font-mono text-slate-400">{ind.case_ref}</td>
                    <td className="py-2.5 text-slate-400 text-[11px]">{ind.source_provenance}</td>
                    <td className="py-2.5">
                      <ClassificationBadge label={ind.ml_label} />
                    </td>
                    <td className="py-2.5">
                      <RiskBadge level={ind.final_risk_level} />
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap">
                      <Link
                        to={`/explain?id=${ind.investigation_id}`}
                        className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 mr-3"
                      >
                        XAI <ArrowUpRight className="w-3.5 h-3.5" />
                      </Link>
                      <button
                        type="button"
                        onClick={() => handleDeleteCase(ind.investigation_id)}
                        className="text-slate-500 hover:text-rose-400"
                        title="Delete case for privacy"
                      >
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
