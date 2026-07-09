import { useEffect, useState } from "react";
import { api } from "../api.js";

export default function ReportsView() {
  const [reports, setReports] = useState([]);
  const [selected, setSelected] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.listReports().then(setReports).catch((e) => setError(e.message));
  }, []);

  function openReport(id) {
    api
      .getReport(id)
      .then(setSelected)
      .catch((e) => setError(e.message));
  }

  return (
    <div>
      {error && <div className="error-box">{error}</div>}

      <div className="panel">
        <h3 style={{ marginTop: 0, color: "var(--brand)" }}>Past scans</h3>
        {reports.length === 0 ? (
          <p className="dim">No scans yet — run one from the Scan tab.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Target</th>
                <th>Findings</th>
                <th>Created</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id}>
                  <td>{r.id}</td>
                  <td>{r.target}</td>
                  <td>{r.finding_count}</td>
                  <td className="dim">{r.created_at}</td>
                  <td>
                    <button className="secondary" onClick={() => openReport(r.id)}>
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="panel">
          <h3 style={{ marginTop: 0, color: "var(--brand)" }}>
            Report #{selected.id} — {selected.target}
          </h3>
          {selected.report.length === 0 ? (
            <p className="dim">No findings.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Target</th>
                  <th>Remediation</th>
                </tr>
              </thead>
              <tbody>
                {selected.report.map((f, i) => (
                  <tr key={i}>
                    <td>
                      <span className={`badge ${f.severity}`}>{f.severity}</span>
                    </td>
                    <td>{f.title}</td>
                    <td>{f.target}</td>
                    <td>{f.remediation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {selected.attack_chains?.length > 0 && (
            <>
              <h4 style={{ color: "var(--brand-soft)" }}>Attack chains</h4>
              {selected.attack_chains.map((chain, i) => (
                <div key={i} className="dim">
                  › {chain}
                </div>
              ))}
            </>
          )}
        </div>
      )}
    </div>
  );
}
