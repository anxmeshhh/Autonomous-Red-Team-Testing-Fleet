import { useEffect, useState } from "react";
import { api } from "../api.js";

export default function AllowlistView() {
  const [entries, setEntries] = useState([]);
  const [host, setHost] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState(null);

  function refresh() {
    api.listAllowlist().then(setEntries).catch((e) => setError(e.message));
  }

  useEffect(refresh, []);

  function addEntry() {
    if (!host) return;
    api
      .addAllowlistEntry({ host, note: note || null, expires: null })
      .then((updated) => {
        setEntries(updated);
        setHost("");
        setNote("");
        setError(null);
      })
      .catch((e) => setError(e.message));
  }

  function removeEntry(h) {
    api
      .removeAllowlistEntry(h)
      .then(setEntries)
      .catch((e) => setError(e.message));
  }

  return (
    <div>
      {error && <div className="error-box">{error}</div>}

      <div className="panel">
        <h3 style={{ marginTop: 0, color: "var(--brand)" }}>Add authorized target</h3>
        <input
          type="text"
          placeholder="host or CIDR"
          value={host}
          onChange={(e) => setHost(e.target.value)}
          style={{ marginRight: 8 }}
        />
        <input
          type="text"
          placeholder="note (optional)"
          value={note}
          onChange={(e) => setNote(e.target.value)}
          style={{ marginRight: 8 }}
        />
        <button className="primary" onClick={addEntry} disabled={!host}>
          Add
        </button>
      </div>

      <div className="panel">
        <h3 style={{ marginTop: 0, color: "var(--brand)" }}>Authorized targets</h3>
        {entries.length === 0 ? (
          <p className="dim">Nothing authorized yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Host</th>
                <th>Note</th>
                <th>Expires</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr key={e.host}>
                  <td>{e.host}</td>
                  <td className="dim">{e.note || ""}</td>
                  <td className="dim">{e.expires || "never"}</td>
                  <td>
                    <button className="secondary" onClick={() => removeEntry(e.host)}>
                      Remove
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
