import { useRef, useState } from "react";
import { api } from "../api.js";

const STAGE_LABELS = {
  recon: "Researcher — recon",
  plan: "Planner — building test plan",
  execute: "Executor — running tests",
  review: "Reviewer — analyzing results",
  done: "Done",
};

function StageEvent({ event }) {
  const { stage, state } = event;
  const label = STAGE_LABELS[stage] || stage;

  let detail = null;
  if (stage === "recon" && state.recon_findings?.length) {
    detail = state.recon_findings.map((f, i) => (
      <div key={i} className="dim">
        - {f.kind}: {f.detail}
      </div>
    ));
  } else if (stage === "plan" && state.planned_tests?.length) {
    detail = state.planned_tests.map((t, i) => (
      <div key={i} className="dim">
        → {t.test_type} ({t.target})
      </div>
    ));
  } else if (stage === "execute" && state.scan_results?.length) {
    detail = state.scan_results.map((r, i) => (
      <div key={i} className="dim">
        {r.tool_used !== "none" ? "✓" : "—"} {r.test_type} ({r.tool_used})
      </div>
    ));
  } else if (stage === "review") {
    detail = <div className="dim">{state.report?.length || 0} finding(s) so far</div>;
  }

  return (
    <div className="stage-line">
      <span className="stage-label">▸ {label}</span>
      {detail}
    </div>
  );
}

function FindingsTable({ report }) {
  if (!report.length) return <p className="dim">No findings.</p>;
  return (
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
        {report.map((f, i) => (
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
  );
}

export default function ScanView() {
  const [target, setTarget] = useState("127.0.0.1");
  const [events, setEvents] = useState([]);
  const [finalState, setFinalState] = useState(null);
  const [reportId, setReportId] = useState(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState(null);
  const sourceRef = useRef(null);

  function startScan() {
    setEvents([]);
    setFinalState(null);
    setReportId(null);
    setError(null);
    setRunning(true);

    const source = new EventSource(api.scanStreamUrl(target));
    sourceRef.current = source;

    source.onmessage = (message) => {
      const event = JSON.parse(message.data);
      if (event.stage === "persisted") {
        setReportId(event.report_id);
        setRunning(false);
        source.close();
        return;
      }
      setEvents((prev) => [...prev, event]);
      setFinalState(event.state);
    };

    source.onerror = () => {
      setError(
        `Can't reach the server or the target was rejected. Check ${api.baseUrl} is running and the target is allowlisted.`
      );
      setRunning(false);
      source.close();
    };
  }

  return (
    <div>
      <div className="panel">
        <label className="dim" htmlFor="target-input">
          Target
        </label>
        <br />
        <input
          id="target-input"
          type="text"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          disabled={running}
          style={{ marginTop: 6, marginRight: 8, width: 220 }}
        />
        <button className="primary" onClick={startScan} disabled={running || !target}>
          {running ? "Scanning…" : "Run scan"}
        </button>
      </div>

      {error && <div className="error-box">{error}</div>}

      {events.length > 0 && (
        <div className="panel">
          {events.map((event, i) => (
            <StageEvent key={i} event={event} />
          ))}
        </div>
      )}

      {finalState && !running && (
        <div className="panel">
          <h3 style={{ color: "var(--brand)", marginTop: 0 }}>
            Scan complete: {finalState.target}
            {reportId && <span className="dim"> (report #{reportId})</span>}
          </h3>
          <FindingsTable report={finalState.report || []} />
          {finalState.attack_chains?.length > 0 && (
            <>
              <h4 style={{ color: "var(--brand-soft)" }}>Attack chains</h4>
              {finalState.attack_chains.map((chain, i) => (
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
