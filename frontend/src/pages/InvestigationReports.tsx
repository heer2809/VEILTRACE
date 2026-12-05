import React, { useEffect, useState } from "react";
import { Download, FileSpreadsheet, FileText } from "lucide-react";
import { api } from "../api/client";
import type { InvestigationSummary, ReportMetadata } from "../types/api";
import { EmptyState, ErrorState, LoadingState, RiskBadge } from "../components/StateViews";

export const InvestigationReports: React.FC = () => {
  const [cases, setCases] = useState<InvestigationSummary[]>([]);
  const [reports, setReports] = useState<ReportMetadata[]>([]);
  const [generatingId, setGeneratingId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([api.listInvestigations(), api.listReports()])
      .then(([invRes, repRes]) => {
        setCases(invRes.items);
        setReports(repRes.reports);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load reports"))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const handleGenerate = async (investigationId: number, format: "pdf" | "csv") => {
    setGeneratingId(investigationId);
    setError(null);
    try {
      const created = await api.generateReport({ investigation_id: investigationId, report_format: format });
      setReports((prev) => [created, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Report generation failed");
    } finally {
      setGeneratingId(null);
    }
  };

  if (loading) return <LoadingState message="Loading investigation history and report archive..." />;
  if (error) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">Investigation Reports</h1>
        <p className="text-xs text-slate-400 mt-1">
          Generate verifiable PDF and CSV case reports containing extracted indicators, model version, evidence, and explicit limitations.
        </p>
      </div>

      {cases.length === 0 ? (
        <EmptyState
          title="No Investigation Cases Yet"
          description="Analyze a URL or email first to generate downloadable PDF or CSV forensic case reports."
        />
      ) : (
        <div className="vt-panel p-5 space-y-4 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-200">
            Generate Report from Investigation History ({cases.length})
          </h2>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="pb-2.5">Case Ref</th>
                <th className="pb-2.5">Type</th>
                <th className="pb-2.5">Summary</th>
                <th className="pb-2.5">Risk</th>
                <th className="pb-2.5">Timestamp</th>
                <th className="pb-2.5 text-right">Generate</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {cases.map((c) => (
                <tr key={c.id} className="hover:bg-slate-800/25">
                  <td className="py-3 font-mono text-cyan-300">{c.case_ref}</td>
                  <td className="py-3 font-mono uppercase text-[11px] text-slate-400">{c.target_type}</td>
                  <td className="py-3 max-w-[260px] truncate text-slate-200" title={c.target_summary}>
                    {c.subject_or_domain || c.target_summary}
                  </td>
                  <td className="py-3">
                    <RiskBadge level={c.risk_level} />
                  </td>
                  <td className="py-3 font-mono text-[11px] text-slate-400">
                    {new Date(c.created_at).toLocaleString()}
                  </td>
                  <td className="py-3 text-right space-x-2 whitespace-nowrap">
                    <button
                      type="button"
                      disabled={generatingId === c.id}
                      onClick={() => handleGenerate(c.id, "pdf")}
                      className="vt-btn-secondary text-[11px] px-2.5 py-1"
                    >
                      <FileText className="w-3.5 h-3.5 text-rose-300" />
                      PDF
                    </button>
                    <button
                      type="button"
                      disabled={generatingId === c.id}
                      onClick={() => handleGenerate(c.id, "csv")}
                      className="vt-btn-secondary text-[11px] px-2.5 py-1"
                    >
                      <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-300" />
                      CSV
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Generated Reports Archive */}
      <div className="vt-panel p-5 space-y-4 overflow-x-auto">
        <h2 className="text-sm font-semibold text-slate-200">Generated Report Archive ({reports.length})</h2>
        {reports.length === 0 ? (
          <p className="text-xs text-slate-500">No reports generated yet. Use the PDF or CSV buttons above.</p>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="pb-2.5">File Name</th>
                <th className="pb-2.5">Case Ref</th>
                <th className="pb-2.5">Format</th>
                <th className="pb-2.5">Model Version</th>
                <th className="pb-2.5">Generated</th>
                <th className="pb-2.5 text-right">Download</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="py-2.5 font-mono text-slate-200">{r.file_name}</td>
                  <td className="py-2.5 font-mono text-cyan-300">{r.case_ref}</td>
                  <td className="py-2.5 uppercase font-mono text-slate-400">{r.report_format}</td>
                  <td className="py-2.5 font-mono text-violet-300">{r.model_version_tag}</td>
                  <td className="py-2.5 font-mono text-[11px] text-slate-400">
                    {new Date(r.generated_at).toLocaleString()}
                  </td>
                  <td className="py-2.5 text-right">
                    <a
                      href={api.getReportDownloadUrl(r.id)}
                      className="inline-flex items-center gap-1.5 text-cyan-400 hover:text-cyan-300"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
