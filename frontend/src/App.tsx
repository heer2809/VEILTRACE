import React from "react";
import { Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { AwarenessLab } from "./pages/AwarenessLab";
import { CommandCenter } from "./pages/CommandCenter";
import { DomainIntelligence } from "./pages/DomainIntelligence";
import { EmailForensics } from "./pages/EmailForensics";
import { ExplainableAI } from "./pages/ExplainableAI";
import { InvestigationReports } from "./pages/InvestigationReports";
import { ResearchEvaluation } from "./pages/ResearchEvaluation";
import { SettingsHealth } from "./pages/SettingsHealth";
import { ThreatExplorer } from "./pages/ThreatExplorer";
import { UrlInvestigation } from "./pages/UrlInvestigation";

export const App: React.FC = () => {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<CommandCenter />} />
        <Route path="/email" element={<EmailForensics />} />
        <Route path="/url" element={<UrlInvestigation />} />
        <Route path="/domain" element={<DomainIntelligence />} />
        <Route path="/explain" element={<ExplainableAI />} />
        <Route path="/explorer" element={<ThreatExplorer />} />
        <Route path="/awareness" element={<AwarenessLab />} />
        <Route path="/research" element={<ResearchEvaluation />} />
        <Route path="/reports" element={<InvestigationReports />} />
        <Route path="/settings" element={<SettingsHealth />} />
      </Route>
    </Routes>
  );
};

export default App;
