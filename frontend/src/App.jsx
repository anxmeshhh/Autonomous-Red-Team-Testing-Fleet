import { useState } from "react";
import ScanView from "./components/ScanView.jsx";
import ReportsView from "./components/ReportsView.jsx";
import AllowlistView from "./components/AllowlistView.jsx";

const TABS = {
  scan: { label: "Scan", component: ScanView },
  reports: { label: "Reports", component: ReportsView },
  allowlist: { label: "Allowlist", component: AllowlistView },
};

export default function App() {
  const [tab, setTab] = useState("scan");
  const Active = TABS[tab].component;

  return (
    <div className="app">
      <div className="brand-header">
        <h1>redteam fleet</h1>
        <span>autonomous testing dashboard</span>
      </div>

      <nav>
        {Object.entries(TABS).map(([key, { label }]) => (
          <button key={key} className={tab === key ? "active" : ""} onClick={() => setTab(key)}>
            {label}
          </button>
        ))}
      </nav>

      <Active />
    </div>
  );
}
