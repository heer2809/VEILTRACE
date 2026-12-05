import React, { useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  BrainCircuit,
  FileCode2,
  Link2,
  MailSearch,
  Paperclip,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { api } from "../api/client";
import type { InvestigationDetail } from "../types/api";
import {
  ClassificationBadge,
  ErrorState,
  LoadingState,
  RiskBadge,
} from "../components/StateViews";

const SAMPLE_PHISH_EMAIL = `From: "PayPal Billing Security" <service@paypa1-alert.xyz>
To: analyst@example.org
Reply-To: dropbox-collect@mail-external-verify.top
Return-Path: <bounce@mail-external-verify.top>
Subject: URGENT: Unauthorized sign-in — verify your password within 24 hours
Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=mail-external-verify.top; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="VTBOUND"

--VTBOUND
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Your account access has been restricted due to suspicious activity. Confirm your password immediately to prevent suspension.</p>
<p>Review details at <a href="http://198.51.100.42/paypal/login">https://www.paypal.com/security</a></p>
</body></html>

--VTBOUND
Content-Type: text/html; name="statement_verify.html"
Content-Disposition: attachment; filename="statement_verify.html"

<html><body>Simulated HTML lure attachment</body></html>
--VTBOUND--`;

const SAMPLE_LEGIT_EMAIL = `From: University Registrar <registrar@stateuniversity.edu>
To: student@stateuniversity.edu
Subject: Fall Semester Registration Schedule Reminder
Date: Thu, 05 Dec 2026 10:15:00 +0000

Hello,

Course registration for the upcoming semester opens Monday at 09:00 AM via the student portal:
https://portal.stateuniversity.edu/registration

Please contact the registrar office during business hours if you have advising holds.

Best regards,
Office of the Registrar`;

export const EmailForensics: React.FC = () => {
  const [rawEmail, setRawEmail] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [storePreview, setStorePreview] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationDetail | null>(null);

  const handleAnalyzeText = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawEmail.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.analyzeEmailText({
        raw_email: rawEmail,
        store_raw_content: storePreview,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Email analysis failed");
    } finally {
      setLoading(false);
    }
  };

  const handleUploadFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setSelectedFile(file);
    setLoading(true);
    setError(null);
    try {
      const res = await api.analyzeEmailUpload(file, storePreview);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to analyze uploaded .eml file");
    } finally {
      setLoading(false);
    }
  };

  const parsed = result?.parsed_data as Record<string, any> | undefined;
  const auth = parsed?.auth as
    | {
        headers_present: boolean;
        spf: string | null;
        dkim: string | null;
        dmarc: string | null;
        raw_authentication_results?: string | null;
      }
    | undefined;
  const links = (parsed?.links || []) as Array<{
    url: string;
    anchor_text: string;
    source: string;
    text_href_mismatch: boolean;
    scheme_unsafe: boolean;
  }>;
  const attachments = (parsed?.attachments || []) as Array<{
    filename: string;
    content_type: string;
    size_bytes: number;
    suspicious_extension: boolean;
  }>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">Email Forensics</h1>
        <p className="text-xs text-slate-400 mt-1">
          Inspect RFC-5322 headers, authentication signals, hyperlink discrepancies, and attachment metadata safely. Scripts, HTML, and attachments are never executed.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <form onSubmit={handleAnalyzeText} className="vt-panel p-5 lg:col-span-2 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="email-raw" className="text-xs font-medium text-slate-300">
              Paste Raw Email (Headers + Body)
            </label>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setRawEmail(SAMPLE_PHISH_EMAIL)}
                className="text-[11px] px-2.5 py-1 rounded bg-rose-500/10 text-rose-300 border border-rose-500/30 hover:bg-rose-500/20"
              >
                Load Phishing Sample
              </button>
              <button
                type="button"
                onClick={() => setRawEmail(SAMPLE_LEGIT_EMAIL)}
                className="text-[11px] px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/20"
              >
                Load Legitimate Sample
              </button>
            </div>
          </div>

          <textarea
            id="email-raw"
            rows={10}
            value={rawEmail}
            onChange={(e) => setRawEmail(e.target.value)}
            placeholder="From: sender@domain.com&#10;Reply-To: ...&#10;Subject: ...&#10;&#10;Paste full raw email source or message body here..."
            className="vt-input font-mono text-xs leading-relaxed"
            required
          />

          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-slate-400 cursor-pointer">
              <input
                type="checkbox"
                checked={storePreview}
                onChange={(e) => setStorePreview(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-cyan-500"
              />
              <span>Store redacted body preview (default off for privacy)</span>
            </label>

            <button type="submit" disabled={loading} className="vt-btn-primary">
              <MailSearch className="w-4 h-4" />
              {loading ? "Inspecting..." : "Run Email Forensics"}
            </button>
          </div>
        </form>

        <div className="vt-panel p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Upload className="w-4 h-4 text-cyan-400" />
              Upload .eml File
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Upload an exported <code className="text-cyan-300">.eml</code> or plain-text email file (max 5 MB). Binary executables are automatically blocked.
            </p>
            <label className="block border border-dashed border-slate-700 hover:border-cyan-500/50 rounded-lg p-6 text-center cursor-pointer bg-[#070d18] transition-colors">
              <FileCode2 className="w-6 h-6 text-cyan-400 mx-auto mb-2" />
              <span className="text-xs font-medium text-slate-200 block">
                {selectedFile ? selectedFile.name : "Choose .eml file to inspect"}
              </span>
              <span className="text-[11px] text-slate-500 block mt-1">
                Parsed in memory; attachments inspected as metadata only
              </span>
              <input
                type="file"
                accept=".eml,.txt"
                onChange={handleUploadFile}
                className="hidden"
              />
            </label>
          </div>

          <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-[11px] text-slate-400 space-y-1">
            <div className="font-medium text-slate-300">Zero-Execution Guarantee</div>
            <p>
              HTML bodies are stripped to plain text. Embedded links and attachments are never opened, fetched automatically, or executed.
            </p>
          </div>
        </div>
      </div>

      {loading && <LoadingState message="Parsing headers, extracting links, and evaluating forensic rules..." />}
      {error && <ErrorState message={error} />}

      {result && !loading && (
        <div className="space-y-6">
          {/* Summary Strip */}
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Case Reference</div>
              <div className="mt-1.5 font-mono text-sm font-semibold text-cyan-300">
                {result.case_ref}
              </div>
              <div className="mt-1 text-[11px] text-slate-500">{result.threat_category}</div>
            </div>
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">ML Classification</div>
              <div className="mt-2">
                <ClassificationBadge label={result.ml_label} confidence={result.ml_confidence} />
              </div>
              <div className="mt-1.5 text-[11px] text-slate-500 font-mono">
                {result.model_version_tag}
              </div>
            </div>
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Heuristic Score</div>
              <div className="mt-1.5 text-xl font-bold font-mono text-slate-100">
                {result.heuristic_score.toFixed(1)} <span className="text-xs text-slate-500">/ 100</span>
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                {result.heuristic_indicators.length} forensic signal(s)
              </div>
            </div>
            <div className="vt-panel p-4">
              <div className="text-[11px] text-slate-400">Final Aggregated Risk</div>
              <div className="mt-1.5 flex items-center gap-2.5">
                <span className="text-xl font-bold font-mono text-slate-100">
                  {result.final_risk_score.toFixed(1)}
                </span>
                <RiskBadge level={result.risk_level} size="md" />
              </div>
              <div className="mt-1 text-[11px] text-slate-500">
                <Link to={`/explain?id=${result.id}`} className="text-cyan-400 hover:underline">
                  View XAI breakdown &rarr;
                </Link>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap gap-3">
            <Link to={`/explain?id=${result.id}`} className="vt-btn-primary text-xs">
              <BrainCircuit className="w-4 h-4" />
              Open Explainable AI Investigation
            </Link>
          </div>

          {/* Headers & Auth + Evidence */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="vt-panel p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-200">
                Extracted Headers &amp; Authentication Signals
              </h2>
              <dl className="space-y-2.5 text-xs">
                {[
                  ["Subject", parsed?.subject || "(none)"],
                  ["From", `${parsed?.from_display ? `"${parsed.from_display}" ` : ""}<${parsed?.from_address || "unknown"}>`],
                  ["Reply-To", parsed?.reply_to_address || "(not specified)"],
                  ["Return-Path", parsed?.return_path_address || "(not specified)"],
                  ["To", parsed?.to_addresses?.join(", ") || "(not specified)"],
                ].map(([label, val]) => (
                  <div key={String(label)} className="vt-panel-muted p-2.5 flex flex-col sm:flex-row sm:justify-between gap-1">
                    <dt className="text-slate-400 font-medium shrink-0">{label}</dt>
                    <dd className="font-mono text-slate-200 break-all sm:text-right">{String(val)}</dd>
                  </div>
                ))}
              </dl>

              <div className="pt-2 border-t border-slate-800 space-y-2">
                <div className="text-xs font-medium text-slate-300">
                  Authentication Header Results
                </div>
                {!auth?.headers_present ? (
                  <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 text-xs text-slate-400">
                    No <code className="text-cyan-300">Authentication-Results</code>,{" "}
                    <code className="text-cyan-300">Received-SPF</code>, or{" "}
                    <code className="text-cyan-300">DKIM-Signature</code> headers were present in this input. Status remains unknown.
                  </div>
                ) : (
                  <div className="grid grid-cols-3 gap-2 text-xs">
                    {[
                      ["SPF", auth.spf ?? "not reported"],
                      ["DKIM", auth.dkim ?? "not reported"],
                      ["DMARC", auth.dmarc ?? "not reported"],
                    ].map(([k, v]) => (
                      <div key={k} className="vt-panel-muted p-2.5">
                        <div className="text-[10px] text-slate-500">{k}</div>
                        <div
                          className={`font-mono font-semibold mt-0.5 ${
                            v === "fail" || v === "softfail"
                              ? "text-rose-300"
                              : v === "pass"
                              ? "text-emerald-300"
                              : "text-slate-300"
                          }`}
                        >
                          {v}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className="vt-panel p-5 space-y-4">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                Forensic Evidence Indicators
              </h2>
              {result.heuristic_indicators.length === 0 ? (
                <div className="vt-panel-muted p-4 flex items-center gap-3 text-xs text-emerald-300">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>No suspicious header, link, or linguistic heuristic rules triggered.</span>
                </div>
              ) : (
                <div className="space-y-2.5 max-h-[360px] overflow-y-auto pr-1">
                  {result.heuristic_indicators.map((ind) => (
                    <div
                      key={ind.rule_id}
                      className="p-3 rounded-lg bg-[#080e1a] border border-slate-800 space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-medium text-slate-200">{ind.title}</span>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="font-mono text-[11px] text-amber-300">
                            +{ind.score_contribution}
                          </span>
                          <RiskBadge level={ind.severity} />
                        </div>
                      </div>
                      <p className="text-[11px] text-slate-400">{ind.evidence}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Links & Attachments */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="vt-panel p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <Link2 className="w-4 h-4 text-cyan-400" />
                Extracted Links ({links.length})
              </h2>
              {links.length === 0 ? (
                <p className="text-xs text-slate-500">No URLs extracted from message body.</p>
              ) : (
                <div className="space-y-2 max-h-64 overflow-y-auto">
                  {links.map((lnk, i) => (
                    <div key={i} className="vt-panel-muted p-2.5 text-xs space-y-1">
                      <div className="font-mono text-slate-200 break-all">{lnk.url}</div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                        <span>source: {lnk.source}</span>
                        {lnk.anchor_text && <span>text: &ldquo;{lnk.anchor_text}&rdquo;</span>}
                        {lnk.text_href_mismatch && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                            Anchor text mismatch
                          </span>
                        )}
                        {lnk.scheme_unsafe && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30">
                            Unsafe URI scheme
                          </span>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="vt-panel p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <Paperclip className="w-4 h-4 text-cyan-400" />
                Attachment Metadata ({attachments.length})
              </h2>
              {attachments.length === 0 ? (
                <p className="text-xs text-slate-500">No attachments declared in MIME structure.</p>
              ) : (
                <div className="space-y-2">
                  {attachments.map((att, i) => (
                    <div key={i} className="vt-panel-muted p-2.5 text-xs flex items-center justify-between gap-2">
                      <div>
                        <div className="font-mono text-slate-200">{att.filename}</div>
                        <div className="text-[11px] text-slate-500">
                          {att.content_type} &bull; {att.size_bytes} bytes
                        </div>
                      </div>
                      {att.suspicious_extension ? (
                        <RiskBadge level="High" />
                      ) : (
                        <RiskBadge level="Informational" />
                      )}
                    </div>
                  ))}
                </div>
              )}
              <div className="p-2.5 rounded bg-slate-900/70 border border-slate-800 text-[11px] text-slate-400 flex items-start gap-2">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                <span>{result.limitations[0]}</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
