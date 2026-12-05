import React, { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  BarChart3,
  BrainCircuit,
  FileText,
  Globe,
  GraduationCap,
  Link2,
  MailSearch,
  Menu,
  Network,
  Settings,
  Shield,
  X,
} from "lucide-react";
import { api } from "../api/client";
import type { HealthResponse } from "../types/api";

const NAV_ITEMS = [
  { to: "/", label: "Command Center", icon: Activity },
  { to: "/email", label: "Email Forensics", icon: MailSearch },
  { to: "/url", label: "URL Investigation", icon: Link2 },
  { to: "/domain", label: "Domain Intelligence", icon: Globe },
  { to: "/explain", label: "Explainable AI", icon: BrainCircuit },
  { to: "/explorer", label: "Threat Explorer", icon: Network },
  { to: "/awareness", label: "Awareness Lab", icon: GraduationCap },
  { to: "/research", label: "Research & Eval", icon: BarChart3 },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/settings", label: "Settings & Health", icon: Settings },
];

export const Layout: React.FC = () => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthErr, setHealthErr] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  useEffect(() => {
    let active = true;
    const load = () => {
      api
        .getHealth()
        .then((res) => {
          if (active) {
            setHealth(res);
            setHealthErr(false);
          }
        })
        .catch(() => {
          if (active) setHealthErr(true);
        });
    };
    load();
    const timer = setInterval(load, 30000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, []);

  const activeModelsCount = health?.models.filter((m) => m.available).length ?? 0;

  return (
    <div className="min-h-screen flex bg-[#050912] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col w-64 shrink-0 border-r border-slate-800/80 bg-[#070c18]/90 backdrop-blur-md">
        <div className="px-5 py-5 border-b border-slate-800/80">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500/20 to-violet-500/20 border border-cyan-500/40 flex items-center justify-center">
              <Shield className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wider text-slate-100">VEILTRACE</div>
              <div className="text-[10px] text-slate-400 tracking-wide uppercase">
                Verifiable Threat Intel
              </div>
            </div>
          </div>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-medium transition-all ${
                    isActive
                      ? "bg-cyan-500/12 text-cyan-300 border border-cyan-500/30 shadow-sm"
                      : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/50 border border-transparent"
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/80 space-y-2 text-xs">
          <div className="flex items-center justify-between text-slate-400">
            <span>API Engine</span>
            {healthErr ? (
              <span className="text-rose-400 font-mono">Offline</span>
            ) : health ? (
              <span className="text-emerald-400 font-mono">Connected</span>
            ) : (
              <span className="text-slate-500 font-mono">Checking...</span>
            )}
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>ML Pipelines</span>
            <span className="font-mono text-violet-300">{activeModelsCount}/2 Active</span>
          </div>
          <p className="text-[10px] text-slate-500 pt-1 leading-relaxed">
            Evidence-first phishing intelligence. Indicators are non-deterministic signals, never standalone proof.
          </p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative w-64 max-w-[80vw] bg-[#070c18] border-r border-slate-800 flex flex-col z-10">
            <div className="px-4 py-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-cyan-400" />
                <span className="text-sm font-bold tracking-wider">VEILTRACE</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                className="p-1.5 text-slate-400 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === "/"}
                    onClick={() => setMobileNavOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-medium ${
                        isActive
                          ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                          : "text-slate-400 hover:text-slate-200 hover:bg-slate-800/50"
                      }`
                    }
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800/80 bg-[#070c18]/75 backdrop-blur-md px-4 sm:px-6 flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 rounded-md border border-slate-700/80 text-slate-300 hover:bg-slate-800"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <span className="text-xs text-slate-400 hidden sm:inline">
              Verifiable Email &amp; Internet Link Intelligence
            </span>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900/90 border border-slate-800">
              <span
                className={`w-2 h-2 rounded-full ${
                  healthErr ? "bg-rose-400" : health?.database_connected ? "bg-emerald-400" : "bg-amber-400"
                }`}
              />
              <span className="text-slate-300 font-mono text-[11px]">
                {healthErr ? "Backend Offline" : health ? `v${health.version}` : "Connecting"}
              </span>
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
