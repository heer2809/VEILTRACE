import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  Cpu,
  Link2,
  MailSearch,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api } from "../api/client";
import type { DashboardSummary } from "../types/api";
import {
  ClassificationBadge,
  EmptyState,
  ErrorState,
  LoadingState,
  RiskBadge,
} from "../components/StateViews";

export const CommandCenter: React.FC = () => {
  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    api
      .getDashboardSummary()
      .then(setData)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load dashboard summary"))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) return <LoadingState message="Loading Intelligence Command Center..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!data) return null;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold tracking-tight text-slate-100">
            Intelligence Command Center
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Live telemetry aggregated exclusively from persisted VEILTRACE investigations and model artifacts.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <Link to="/url" className="vt-btn-primary text-xs">
            <Link2 className="w-3.5 h-3.5" />
            Analyze URL
          </Link>
          <Link to="/email" className="vt-btn-secondary text-xs">
            <MailSearch className="w-3.5 h-3.5" />
            Analyze Email
          </Link>
          <button
            type="button"
            onClick={load}
            className="p-2 rounded-lg border border-slate-800 bg-slate-900/70 text-slate-400 hover:text-slate-200"
            title="Refresh telemetry"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="vt-panel p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Emails Analysed</span>
            <MailSearch className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2.5 text-2xl font-bold font-mono text-slate-100">
            {data.total_emails_analysed}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Total cases: {data.total_investigations}
          </div>
        </div>

        <div className="vt-panel p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>URLs Analysed</span>
            <Link2 className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2.5 text-2xl font-bold font-mono text-slate-100">
            {data.total_urls_analysed}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Lexical + structural + ML inspection
          </div>
        </div>

        <div className="vt-panel p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>ML Classifications</span>
            <ShieldCheck className="w-4 h-4 text-violet-400" />
          </div>
          <div className="mt-2.5 flex items-baseline gap-3 font-mono">
            <span className="text-2xl font-bold text-rose-300">{data.phishing_count}</span>
            <span className="text-xs text-slate-500">phishing</span>
            <span className="text-xl font-bold text-emerald-300">{data.legitimate_count}</span>
            <span className="text-xs text-slate-500">legit</span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {data.unknown_count} heuristic-only / unclassified
          </div>
        </div>

        <div className="vt-panel p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>High / Critical Risk</span>
            <AlertOctagon className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2.5 text-2xl font-bold font-mono text-amber-300">
            {data.high_risk_findings}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Aggregated score &ge; 60 / 100
          </div>
        </div>
      </div>

      {/* Model Status Bar */}
      <div className="vt-panel p-4 flex flex-col md:flex-row md:items-center md:justify-between gap-3">
        <div className="flex items-center gap-2.5 text-xs">
          <Cpu className="w-4 h-4 text-violet-400" />
          <span className="font-medium text-slate-200">Active ML Models &amp; Freshness:</span>
          <div className="flex flex-wrap gap-2">
            {data.models.map((m) => (
              <span
                key={m.task_type}
                className={`px-2.5 py-0.5 rounded-full border text-[11px] font-mono ${
                  m.available
                    ? "bg-violet-500/15 text-violet-200 border-violet-500/35"
                    : "bg-slate-800/80 text-slate-400 border-slate-700"
                }`}
              >
                {m.task_type.toUpperCase()}: {m.available ? `${m.version_tag} (${m.algorithm})` : "Heuristic fallback"}
              </span>
            ))}
          </div>
        </div>
        <div className="text-[11px] text-slate-500 font-mono">
          Synced {new Date(data.last_updated).toLocaleTimeString()}
        </div>
      </div>

      {data.total_investigations === 0 ? (
        <EmptyState
          title="No Investigations Recorded Yet"
          description="Your local threat database is clean. Submit an email (.eml or raw headers/body) or a suspicious URL to begin generating evidence, ML classifications, and trend telemetry."
          action={
            <div className="flex items-center gap-3">
              <Link to="/url" className="vt-btn-primary text-xs">
                Inspect a URL
              </Link>
              <Link to="/email" className="vt-btn-secondary text-xs">
                Inspect an Email
              </Link>
            </div>
          }
        />
      ) : (
        <>
          {/* Charts */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="vt-panel p-5">
              <h2 className="text-sm font-semibold text-slate-200">Detection Volume Trend</h2>
              <p className="text-[11px] text-slate-400 mb-4">
                Daily counts derived from stored investigation timestamps
              </p>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={data.detection_trends}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1222",
                        borderColor: "#1e2d4a",
                        fontSize: "12px",
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="phishing"
                      stackId="1"
                      stroke="#fb7185"
                      fill="#fb7185"
                      fillOpacity={0.22}
                      name="ML Phishing"
                    />
                    <Area
                      type="monotone"
                      dataKey="legitimate"
                      stackId="1"
                      stroke="#34d399"
                      fill="#34d399"
                      fillOpacity={0.18}
                      name="ML Legitimate"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="vt-panel p-5">
              <h2 className="text-sm font-semibold text-slate-200">Threat Category Distribution</h2>
              <p className="text-[11px] text-slate-400 mb-4">
                Observed evidence classifications across local cases
              </p>
              <div className="h-60">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.threat_categories} layout="vertical" margin={{ left: 10 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                    <YAxis
                      type="category"
                      dataKey="category"
                      stroke="#94a3b8"
                      fontSize={11}
                      width={155}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1222",
                        borderColor: "#1e2d4a",
                        fontSize: "12px",
                      }}
                    />
                    <Bar dataKey="count" fill="#38bdf8" radius={[0, 4, 4, 0]} name="Cases" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Recent Investigations + Activity Feed */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            <div className="vt-panel p-5 xl:col-span-2 overflow-hidden">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-sm font-semibold text-slate-200">Recent Investigations</h2>
                <Link to="/explorer" className="text-xs text-cyan-400 hover:text-cyan-300">
                  Explore all &rarr;
                </Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="pb-2.5 font-medium">Case</th>
                      <th className="pb-2.5 font-medium">Type</th>
                      <th className="pb-2.5 font-medium">Target / Domain</th>
                      <th className="pb-2.5 font-medium">ML Label</th>
                      <th className="pb-2.5 font-medium">Risk</th>
                      <th className="pb-2.5 font-medium text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {data.recent_investigations.map((item) => (
                      <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 font-mono text-slate-300 whitespace-nowrap">
                          {item.case_ref}
                        </td>
                        <td className="py-3 uppercase font-mono text-[11px] text-slate-400">
                          {item.target_type}
                        </td>
                        <td className="py-3 max-w-[240px] truncate text-slate-200" title={item.target_summary}>
                          {item.subject_or_domain || item.target_summary}
                        </td>
                        <td className="py-3">
                          <ClassificationBadge label={item.ml_label} confidence={item.ml_confidence} />
                        </td>
                        <td className="py-3">
                          <RiskBadge level={item.risk_level} />
                        </td>
                        <td className="py-3 text-right">
                          <Link
                            to={`/explain?id=${item.id}`}
                            className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300"
                          >
                            XAI <ArrowUpRight className="w-3.5 h-3.5" />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="vt-panel p-5">
              <div className="flex items-center gap-2 mb-4">
                <Activity className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-semibold text-slate-200">Audit &amp; Activity Feed</h2>
              </div>
              {data.recent_activity.length === 0 ? (
                <p className="text-xs text-slate-500">No audit events logged yet.</p>
              ) : (
                <ul className="space-y-3">
                  {data.recent_activity.map((evt) => (
                    <li
                      key={evt.id}
                      className="p-2.5 rounded-lg bg-[#080e1a] border border-slate-800/70 text-xs"
                    >
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
                        <span className="text-cyan-400/90">{evt.event_type}</span>
                        <span>{new Date(evt.created_at).toLocaleTimeString()}</span>
                      </div>
                      <p className="text-slate-300 mt-1 leading-relaxed">{evt.summary}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
