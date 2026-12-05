import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Calendar, Globe, Lock, Server, ShieldQuestion } from "lucide-react";
import { api } from "../api/client";
import type { DomainInspectionResponse } from "../types/api";
import { ErrorState, LoadingState } from "../components/StateViews";

const StatusPill: React.FC<{ status: string }> = ({ status }) => {
  const styles: Record<string, string> = {
    available: "bg-emerald-500/15 text-emerald-300 border-emerald-500/35",
    confirmed_malicious: "bg-rose-500/15 text-rose-300 border-rose-500/40",
    suspicious: "bg-amber-500/15 text-amber-300 border-amber-500/40",
    unknown: "bg-slate-700/40 text-slate-300 border-slate-600/50",
    unavailable: "bg-slate-800/80 text-slate-400 border-slate-700",
    not_configured: "bg-slate-800/80 text-slate-400 border-slate-700",
  };
  return (
    <span
      className={`px-2 py-0.5 rounded-full border text-[11px] font-mono ${
        styles[status] || styles.unknown
      }`}
    >
      {status}
    </span>
  );
};

export const DomainIntelligence: React.FC = () => {
  const [searchParams] = useSearchParams();
  const initialDomain = searchParams.get("domain") || "";

  const [domainInput, setDomainInput] = useState(initialDomain);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainInspectionResponse | null>(null);

  const runInspect = async (target: string) => {
    if (!target.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.inspectDomain(target.trim());
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Domain inspection failed");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (initialDomain) {
      runInspect(initialDomain);
    }
  }, [initialDomain]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    runInspect(domainInput);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">Domain Intelligence</h1>
        <p className="text-xs text-slate-400 mt-1">
          Inspect live DNS posture, SSRF-guarded TLS certificate metadata, public RDAP domain age, and optional threat-intelligence providers. Unavailable fields are never fabricated.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="vt-panel p-5 flex flex-col sm:flex-row gap-3">
        <input
          type="text"
          value={domainInput}
          onChange={(e) => setDomainInput(e.target.value)}
          placeholder="example.org"
          className="vt-input font-mono text-xs flex-1"
          required
        />
        <button type="submit" disabled={loading} className="vt-btn-primary shrink-0">
          <Globe className="w-4 h-4" />
          {loading ? "Inspecting..." : "Inspect Domain"}
        </button>
      </form>

      {loading && <LoadingState message="Querying DNS, TLS handshake, and RDAP metadata..." />}
      {error && <ErrorState message={error} />}

      {result && !loading && (
        <div className="space-y-6">
          {/* Top Overview Cards */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Inspected Domain</div>
              <div className="mt-1.5 font-mono text-sm font-semibold text-cyan-300">
                {result.domain}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">SSRF policy verified</div>
            </div>

            <div className="vt-panel p-4">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>DNS Posture</span>
                <StatusPill status={result.dns.status} />
              </div>
              <div className="mt-2 text-xs text-slate-200 font-mono">
                SPF: {result.dns.spf_present ? "Present" : "Absent"} &bull; DMARC:{" "}
                {result.dns.dmarc_present ? result.dns.dmarc_policy || "Present" : "Absent"}
              </div>
            </div>

            <div className="vt-panel p-4">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>TLS Certificate</span>
                <StatusPill status={result.tls.status} />
              </div>
              <div className="mt-2 text-xs text-slate-200 font-mono">
                {result.tls.days_remaining !== null
                  ? `${result.tls.days_remaining} days remaining`
                  : "Unavailable"}
              </div>
            </div>

            <div className="vt-panel p-4">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>Domain Age (RDAP)</span>
                <StatusPill status={result.rdap.status} />
              </div>
              <div className="mt-2 text-xs text-slate-200 font-mono">
                {result.rdap.domain_age_days !== null
                  ? `${result.rdap.domain_age_days} days old`
                  : "Unavailable"}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* DNS Details */}
            <div className="vt-panel p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                  <Server className="w-4 h-4 text-cyan-400" />
                  DNS Records
                </h2>
                <StatusPill status={result.dns.status} />
              </div>
              <p className="text-[11px] text-slate-400">{result.dns.notes}</p>
              <div className="space-y-2.5 text-xs">
                {[
                  ["A Records", result.dns.a_records],
                  ["AAAA Records", result.dns.aaaa_records],
                  ["MX Records", result.dns.mx_records],
                  ["NS Records", result.dns.ns_records],
                  ["TXT Records", result.dns.txt_records],
                ].map(([label, recs]) => (
                  <div key={String(label)} className="vt-panel-muted p-2.5">
                    <div className="text-[10px] uppercase text-slate-500 mb-1">{label}</div>
                    {(recs as string[]).length === 0 ? (
                      <div className="text-slate-500 font-mono">None observed</div>
                    ) : (
                      <div className="font-mono text-slate-200 space-y-0.5 break-all">
                        {(recs as string[]).map((r, i) => (
                          <div key={i}>{r}</div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>

            {/* TLS + RDAP + External Reputation */}
            <div className="space-y-6">
              <div className="vt-panel p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                    <Lock className="w-4 h-4 text-cyan-400" />
                    TLS Handshake Metadata
                  </h2>
                  <StatusPill status={result.tls.status} />
                </div>
                <p className="text-[11px] text-slate-400">{result.tls.notes}</p>
                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                  {[
                    ["Subject", result.tls.subject],
                    ["Issuer", result.tls.issuer],
                    ["Valid From", result.tls.not_before],
                    ["Valid Until", result.tls.not_after],
                    ["SAN Count", result.tls.san_count],
                  ].map(([k, v]) => (
                    <div key={String(k)} className="vt-panel-muted p-2.5">
                      <dt className="text-[10px] uppercase text-slate-500">{k}</dt>
                      <dd className="font-mono text-slate-200 mt-1 break-all">
                        {v !== null && v !== undefined ? String(v) : "Unavailable"}
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>

              <div className="vt-panel p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                    <Calendar className="w-4 h-4 text-cyan-400" />
                    RDAP Registration Details
                  </h2>
                  <StatusPill status={result.rdap.status} />
                </div>
                <p className="text-[11px] text-slate-400">{result.rdap.notes}</p>
                <dl className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                  <div className="vt-panel-muted p-2.5">
                    <dt className="text-[10px] uppercase text-slate-500">Registrar</dt>
                    <dd className="font-mono text-slate-200 mt-1">
                      {result.rdap.registrar || "Unavailable"}
                    </dd>
                  </div>
                  <div className="vt-panel-muted p-2.5">
                    <dt className="text-[10px] uppercase text-slate-500">Created Date</dt>
                    <dd className="font-mono text-slate-200 mt-1">
                      {result.rdap.created_date || "Unavailable"}
                    </dd>
                  </div>
                  <div className="vt-panel-muted p-2.5">
                    <dt className="text-[10px] uppercase text-slate-500">Domain Age</dt>
                    <dd className="font-mono text-slate-200 mt-1">
                      {result.rdap.domain_age_days !== null
                        ? `${result.rdap.domain_age_days} days`
                        : "Unavailable"}
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="vt-panel p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                    <ShieldQuestion className="w-4 h-4 text-violet-400" />
                    External Threat Intelligence Integrations
                  </h2>
                  <StatusPill status={result.reputation.overall_status} />
                </div>
                <div className="space-y-2">
                  {result.reputation.providers.map((p) => (
                    <div
                      key={p.provider}
                      className="vt-panel-muted p-2.5 flex items-center justify-between gap-2 text-xs"
                    >
                      <div>
                        <div className="font-medium text-slate-200">{p.provider}</div>
                        <div className="text-[11px] text-slate-400">{p.summary}</div>
                      </div>
                      <StatusPill status={p.status} />
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
