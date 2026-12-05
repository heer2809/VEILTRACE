import React, { useEffect, useState } from "react";
import { Award, CheckCircle2, Eye, GraduationCap, ShieldAlert, XCircle } from "lucide-react";
import { api } from "../api/client";
import type { AwarenessScenario, AwarenessSubmitResponse } from "../types/api";
import { ErrorState, LoadingState } from "../components/StateViews";

export const AwarenessLab: React.FC = () => {
  const [scenarios, setScenarios] = useState<AwarenessScenario[]>([]);
  const [stats, setStats] = useState({ total_attempts: 0, total_correct: 0, accuracy_pct: 0 });
  const [activeIdx, setActiveIdx] = useState(0);
  const [selectedOption, setSelectedOption] = useState<string>("");
  const [feedback, setFeedback] = useState<AwarenessSubmitResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    api
      .listAwarenessScenarios()
      .then((res) => {
        setScenarios(res.scenarios);
        setStats(res.stats);
      })
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load Awareness Lab"))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <LoadingState message="Loading interactive Awareness Lab..." />;
  if (error) return <ErrorState message={error} />;
  if (scenarios.length === 0) return null;

  const current = scenarios[activeIdx];

  const handleSelectScenario = (idx: number) => {
    setActiveIdx(idx);
    setSelectedOption("");
    setFeedback(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedOption) return;
    setSubmitting(true);
    try {
      const res = await api.submitAwarenessAnswer({
        scenario_id: current.id,
        selected_option_id: selectedOption,
      });
      setFeedback(res);
      setStats({
        total_attempts: res.total_attempts,
        total_correct: res.total_correct,
        accuracy_pct: res.accuracy_pct,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Submission failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-semibold text-slate-100">Awareness Lab</h1>
          <p className="text-xs text-slate-400 mt-1">
            Safe, fictional phishing-recognition drills. Zero real emails sent; zero credentials collected.
          </p>
        </div>

        <div className="vt-panel px-4 py-2.5 flex items-center gap-4 text-xs">
          <div className="flex items-center gap-1.5 text-cyan-300">
            <Award className="w-4 h-4" />
            <span className="font-mono font-semibold">{stats.accuracy_pct}%</span> Accuracy
          </div>
          <span className="text-slate-500 font-mono">
            {stats.total_correct}/{stats.total_attempts} Correct
          </span>
        </div>
      </div>

      {/* Scenario Switcher */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {scenarios.map((sc, idx) => (
          <button
            key={sc.id}
            type="button"
            onClick={() => handleSelectScenario(idx)}
            className={`text-left p-3.5 rounded-xl border transition-all ${
              idx === activeIdx
                ? "bg-cyan-500/10 border-cyan-500/45 text-slate-100"
                : "bg-[#0b1222]/75 border-slate-800/80 text-slate-400 hover:border-slate-700 hover:text-slate-200"
            }`}
          >
            <div className="flex items-center justify-between text-[10px] font-mono uppercase">
              <span className="text-cyan-400">{sc.difficulty}</span>
              <span>{sc.channel}</span>
            </div>
            <div className="mt-1.5 text-xs font-semibold line-clamp-1">{sc.title}</div>
            <div className="mt-0.5 text-[11px] text-slate-500 line-clamp-1">{sc.category}</div>
          </button>
        ))}
      </div>

      {/* Simulated Safe Inspection Card + Quiz */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="vt-panel p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <Eye className="w-4 h-4 text-cyan-400" />
              Simulated Artifact (Fictional Sample)
            </h2>
            <span className="px-2 py-0.5 rounded bg-violet-500/15 text-violet-300 border border-violet-500/30 text-[10px] font-mono">
              SAFE SANDBOX
            </span>
          </div>

          <div className="vt-panel-muted p-4 space-y-2.5 text-xs">
            <div className="grid grid-cols-3 gap-2 border-b border-slate-800 pb-2">
              <span className="text-slate-500">From Display:</span>
              <span className="col-span-2 font-mono text-slate-200">{current.sender_display}</span>
              <span className="text-slate-500">From Address:</span>
              <span className="col-span-2 font-mono text-amber-300">{current.sender_address}</span>
              <span className="text-slate-500">Reply-To:</span>
              <span className="col-span-2 font-mono text-slate-300">
                {current.reply_to || "(none specified)"}
              </span>
              <span className="text-slate-500">Subject:</span>
              <span className="col-span-2 font-medium text-slate-100">{current.subject}</span>
            </div>

            <p className="text-slate-300 leading-relaxed pt-1">{current.body_preview}</p>

            <div className="mt-3 p-3 rounded-lg bg-[#050912] border border-slate-800 space-y-1">
              <div className="text-[10px] uppercase text-slate-500">
                Link Preview (Hover Inspection — Never Clickable)
              </div>
              <div className="text-xs text-cyan-300 underline decoration-dashed">
                {current.displayed_link_text}
              </div>
              <div className="text-[11px] font-mono text-slate-400 break-all">
                Actual href: <span className="text-rose-300">{current.actual_destination_url}</span>
              </div>
            </div>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="vt-panel p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <GraduationCap className="w-4 h-4 text-violet-400" />
            Diagnostic Question
          </h2>
          <p className="text-xs text-slate-200 leading-relaxed">{current.question}</p>

          <div className="space-y-2">
            {current.options.map((opt) => (
              <label
                key={opt.id}
                className={`flex items-start gap-2.5 p-3 rounded-lg border text-xs cursor-pointer transition-colors ${
                  selectedOption === opt.id
                    ? "bg-cyan-500/10 border-cyan-500/45 text-slate-100"
                    : "bg-[#080e1a] border-slate-800 text-slate-300 hover:border-slate-700"
                }`}
              >
                <input
                  type="radio"
                  name="quiz-opt"
                  value={opt.id}
                  checked={selectedOption === opt.id}
                  onChange={() => setSelectedOption(opt.id)}
                  className="mt-0.5 text-cyan-500 bg-slate-900 border-slate-600"
                />
                <span>{opt.label}</span>
              </label>
            ))}
          </div>

          <button type="submit" disabled={!selectedOption || submitting} className="vt-btn-primary">
            {submitting ? "Checking..." : "Submit Assessment"}
          </button>

          {feedback && (
            <div
              className={`p-4 rounded-lg border space-y-2 text-xs ${
                feedback.is_correct
                  ? "bg-emerald-500/10 border-emerald-500/35"
                  : "bg-amber-500/10 border-amber-500/35"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                {feedback.is_correct ? (
                  <>
                    <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                    <span className="text-emerald-300">Correct Analysis (+{feedback.score_delta} pts)</span>
                  </>
                ) : (
                  <>
                    <XCircle className="w-4 h-4 text-amber-400" />
                    <span className="text-amber-300">
                      Review Recommended (Correct Option: {feedback.correct_option_id.toUpperCase()})
                    </span>
                  </>
                )}
              </div>
              <p className="text-slate-200 leading-relaxed">{feedback.explanation}</p>
              <div className="pt-1 space-y-1">
                <div className="text-[11px] font-medium text-slate-300 flex items-center gap-1.5">
                  <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                  Key Takeaways:
                </div>
                <ul className="list-disc pl-5 text-[11px] text-slate-300 space-y-0.5">
                  {feedback.red_flags.map((rf, i) => (
                    <li key={i}>{rf}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </form>
      </div>
    </div>
  );
};
