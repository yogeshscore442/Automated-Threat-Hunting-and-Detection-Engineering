import { useEffect, useState } from "react";
import { Layout, type NavTab } from "./components/Layout";
import { api } from "./services/api";
import type { DashboardSummary, HealthResponse } from "./types/api";
import { OverviewPage } from "./pages/OverviewPage";
import { TelemetryPage } from "./pages/TelemetryPage";
import { AlertsPage } from "./pages/AlertsPage";
import { RulesPage } from "./pages/RulesPage";
import { HuntingPage } from "./pages/HuntingPage";
import { CasesPage } from "./pages/CasesPage";
import { MitrePage } from "./pages/MitrePage";

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<DashboardSummary | null>(null);

  const refreshGlobal = async () => {
    try {
      const [h, s] = await Promise.all([api.getHealth(), api.getDashboard()]);
      setHealth(h);
      setSummary(s);
    } catch {
      setHealth(null);
    }
  };

  useEffect(() => {
    void refreshGlobal();
  }, []);

  return (
    <Layout activeTab={activeTab} onSelectTab={setActiveTab} health={health}>
      {activeTab === "overview" && <OverviewPage summary={summary} onRefresh={refreshGlobal} />}
      {activeTab === "telemetry" && <TelemetryPage onDataChanged={refreshGlobal} />}
      {activeTab === "alerts" && (
        <AlertsPage onDataChanged={refreshGlobal} onCaseCreated={() => setActiveTab("cases")} />
      )}
      {activeTab === "rules" && <RulesPage onDataChanged={refreshGlobal} />}
      {activeTab === "hunting" && <HuntingPage />}
      {activeTab === "cases" && <CasesPage />}
      {activeTab === "mitre" && <MitrePage />}
    </Layout>
  );
}

export default App;
