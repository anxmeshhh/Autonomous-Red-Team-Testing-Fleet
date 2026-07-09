// Thin fetch wrapper over the FastAPI backend. No business logic here.

const BASE_URL = import.meta.env.VITE_API_URL || "http://localhost:8000";

async function request(path, options) {
  const response = await fetch(`${BASE_URL}${path}`, options);
  if (!response.ok) {
    let detail = response.statusText;
    try {
      const body = await response.json();
      detail = body.detail || detail;
    } catch {
      // response wasn't JSON, keep statusText
    }
    throw new Error(detail);
  }
  return response.status === 204 ? null : response.json();
}

export const api = {
  baseUrl: BASE_URL,
  health: () => request("/health"),
  listReports: () => request("/reports"),
  getReport: (id) => request(`/reports/${id}`),
  listAllowlist: () => request("/allowlist"),
  addAllowlistEntry: (entry) =>
    request("/allowlist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(entry),
    }),
  removeAllowlistEntry: (host) =>
    request(`/allowlist/${encodeURIComponent(host)}`, { method: "DELETE" }),
  scanStreamUrl: (target) => `${BASE_URL}/scan/stream?target=${encodeURIComponent(target)}`,
};
