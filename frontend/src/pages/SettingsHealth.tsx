import React, { useEffect, useState } from "react";
import { Activity, CheckCircle2, Cpu, Database, Lock, Save, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { HealthResponse, SettingsResponse } from "../types/api";
import { ErrorState, LoadingState } from "../components/StateViews";

export const SettingsHealth: React.FC = () => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [storeRaw, setStoreRaw] = useState(false);
  const [retentionDays, setRetentionDays] = useState(30);
  const [allowRedirect, setAllowRedirect] = useState(true);
  const [mlWeight, setMlWeight] = useState(0.45);
  const [heurWeight, setHeurWeight] = useState(0.40);
  const [repWeight, setRepWeight] = useState(0.15);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([api.getHealth(), api.getSettings()])
      .then(([h, s]) => {
        setHealth(h);
        setSettings(s);
        setStoreRaw(s.store_raw_email);
        setRetentionDays(s.retention_days);
        setAllowRedirect(s.allow_active_url_redirect_trace);
        setMlWeight(s.risk_weights.ml_weight);
        setHeurWeight(s.risk_weights.heuristic_weight);
        setRepWeight(s.risk_weights.reputation_weight);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load system settings"))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setStatusMsg(null);
    setError(null);
    try {
      const updated = await api.updateSettings({
        store_raw_email: storeRaw,
        retention_days: retentionDays,
        allow_active_url_redirect_trace: allowRedirect,
        ml_weight: mlWeight,
        heuristic_weight: heurWeight,
        reputation_weight: repWeight,
      });
      setSettings(updated);
      setStatusMsg("Privacy, retention, and risk-aggregation settings saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update settings");
    } finally {
      setSaving(false);
    }
  };

  const handlePurge = async (mode: "expired" | "all") => {
    setStatusMsg(null);
    setError(null);
    try {
      const res = await api.purgeData(mode);
      setStatusMsg(res.message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Purge operation failed");
    }
  };

  if (loading) return <LoadingState message="Checking system health and configuration..." />;
  if (error && !settings) return <ErrorState message={error} onRetry={load} />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">
          Settings &amp; System Health
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Inspect backend connectivity, loaded ML artifacts, optional threat-intelligence API status, and privacy retention policies.
        </p>
      </div>

      {error && <ErrorState message={error} />}
      {statusMsg && (
        <div className="vt-panel p-3.5 border-emerald-500/40 bg-emerald-500/10 text-xs text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Health Cards */}
      {health && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="vt-panel p-5">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Activity className="w-4 h-4 text-cyan-400" />
              Backend Connectivity
            </div>
            <div className="mt-2 text-lg font-semibold text-emerald-300 capitalize">
              {health.status} (v{health.version})
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1">
              Uptime: {health.uptime_seconds}s &bull; env={health.environment}
            </div>
          </div>

          <div className="vt-panel p-5">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Database className="w-4 h-4 text-cyan-400" />
              Database Layer
            </div>
            <div className="mt-2 text-lg font-semibold text-slate-100">
              {health.database_connected ? "SQLite Active" : "Disconnected"}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              Max upload size: {Math.round((settings?.max_email_upload_bytes || 0) / (1024 * 1024))} MB
            </div>
          </div>

          <div className="vt-panel p-5">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Cpu className="w-4 h-4 text-violet-400" />
              Model Availability
            </div>
            <div className="mt-2 space-y-1 text-xs font-mono">
              {health.models.map((m) => (
                <div key={m.task_type} className="flex justify-between">
                  <span className="text-slate-400 uppercase">{m.task_type}:</span>
                  <span className={m.available ? "text-violet-300" : "text-amber-300"}>
                    {m.available ? `${m.version_tag} (${m.algorithm})` : "Unavailable"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Privacy & Risk Weight Form */}
        <form onSubmit={handleSave} className="vt-panel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400" />
            Privacy, Retention &amp; Risk Engine Weights
          </h2>

          <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={storeRaw}
              onChange={(e) => setStoreRaw(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-cyan-500"
            />
            <span>Store redacted email body previews by default (recommended OFF)</span>
          </label>

          <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={allowRedirect}
              onChange={(e) => setAllowRedirect(e.target.checked)}
              className="rounded border-slate-600 bg-slate-900 text-cyan-500"
            />
            <span>Allow opt-in SSRF-guarded URL redirect tracing</span>
          </label>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Retention Window (days)</label>
            <input
              type="number"
              min={1}
              max={365}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="vt-input font-mono text-xs w-36"
            />
          </div>

          <div className="grid grid-cols-3 gap-3 pt-1">
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">ML Weight</label>
              <input
                type="number"
                step="0.05"
                min={0}
                max={1}
                value={mlWeight}
                onChange={(e) => setMlWeight(Number(e.target.value))}
                className="vt-input font-mono text-xs"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Heuristic Weight</label>
              <input
                type="number"
                step="0.05"
                min={0}
                max={1}
                value={heurWeight}
                onChange={(e) => setHeurWeight(Number(e.target.value))}
                className="vt-input font-mono text-xs"
              />
            </div>
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">Reputation Weight</label>
              <input
                type="number"
                step="0.05"
                min={0}
                max={1}
                value={repWeight}
                onChange={(e) => setRepWeight(Number(e.target.value))}
                className="vt-input font-mono text-xs"
              />
            </div>
          </div>

          <button type="submit" disabled={saving} className="vt-btn-primary text-xs">
            <Save className="w-3.5 h-3.5" />
            {saving ? "Saving..." : "Save Configuration"}
          </button>
        </form>

        {/* External Integrations + Data Purge */}
        <div className="space-y-6">
          <div className="vt-panel p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-200">
              Optional Threat-Intelligence API Integrations
            </h2>
            <p className="text-[11px] text-slate-400">
              API keys are configured server-side in <code className="text-cyan-300">.env</code> and never exposed to the browser.
            </p>
            {settings && (
              <div className="space-y-2 text-xs">
                {Object.entries(settings.integrations).map(([k, v]) => (
                  <div key={k} className="vt-panel-muted p-2.5 flex items-center justify-between">
                    <span className="uppercase font-mono text-slate-300">{k}</span>
                    <span
                      className={`px-2 py-0.5 rounded-full font-mono text-[11px] border ${
                        v === "configured"
                          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                          : "bg-slate-800 text-slate-400 border-slate-700"
                      }`}
                    >
                      {v}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="vt-panel p-5 space-y-3 border-rose-500/25">
            <h2 className="text-sm font-semibold text-slate-200">Data Retention &amp; Purge Controls</h2>
            <p className="text-xs text-slate-400">
              Remove expired investigations or wipe all stored case records and extracted indicators immediately.
            </p>
            <div className="flex flex-wrap gap-3">
              <button
                type="button"
                onClick={() => handlePurge("expired")}
                className="vt-btn-secondary text-xs"
              >
                <Trash2 className="w-3.5 h-3.5 text-amber-300" />
                Purge Expired Cases
              </button>
              <button
                type="button"
                onClick={() => handlePurge("all")}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium bg-rose-500/15 text-rose-300 border border-rose-500/40 hover:bg-rose-500/25"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Purge All Investigations
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
