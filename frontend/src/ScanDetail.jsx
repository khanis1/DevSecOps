import React, { useEffect, useState } from "react";
import { AlertOctagon, ArrowLeft, Bug, CheckCircle2, Database, FileText, Search, ShieldAlert } from "lucide-react";

const severities = [["CRITICAL", "var(--critical-solid)"], ["HIGH", "var(--accent)"], ["MEDIUM", "var(--warning-solid)"], ["LOW", "var(--info-solid)"], ["INFO", "var(--line-strong)"]];
const closed = ["Resolved", "False Positive", "Risk Accepted"];

// One scan: its own numbers, scanner results, findings and report downloads.
export default function ScanDetail({ scanId, apiFetch, toRow, findings, Metric, FindingsTable, onBack, onStatusChange, onViewDetails, onDownload }) {
  const [scan, setScan] = useState(null), [error, setError] = useState("");
  const [query, setQuery] = useState(""), [filter, setFilter] = useState("All");

  useEffect(() => {
    let current = true;
    setScan(null); setError("");
    apiFetch("/api/v1/scans/" + scanId)
      .then(async response => {
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Could not load this scan");
        if (current) setScan(data);
      })
      .catch(e => current && setError(e.message));
    return () => { current = false; };
  }, [scanId, apiFetch]);

  const back = <button className="text-link" onClick={onBack}><ArrowLeft size={14}/> Back</button>;
  if (error) return <>{back}<div className="notice problem" role="alert"><b>Cannot load this scan.</b> {error}</div></>;
  if (!scan) return <>{back}<div className="compact-empty" role="status">Loading scan #{scanId}…</div></>;

  // Triage status lives with the project-wide findings list, so take it from there.
  const latest = new Map(findings.filter(f => f.project === scan.project && (f.revision || "") === (scan.revision || "")).map(f => [f.id, f]));
  const rank = row => { const i = severities.findIndex(([name]) => name === row.severity); return i < 0 ? severities.length : i; };
  const rows = (scan.results || []).flatMap(result => result.findings || []).map(finding => {
    const row = toRow({ ...finding, project: scan.project, revision: scan.revision || "" });
    const state = latest.get(row.id);
    return state ? { ...row, status: state.status, assignee: state.assignee, triage_note: state.triage_note, risk_acceptance_until: state.risk_acceptance_until } : row;
  }).sort((a, b) => rank(a) - rank(b));
  const shown = rows.filter(r => (filter === "All" || r.severity === filter) && [r.title, r.file, r.engine].join(" ").toLowerCase().includes(query.toLowerCase()));
  const count = name => rows.filter(r => r.severity === name).length;
  const done = rows.filter(r => closed.includes(r.status)).length;
  const hasSbom = (scan.results || []).some(r => r.artifacts?.sbom_cyclonedx);

  return <>
    {back}
    <section className="panel">
      <div className="panel-heading">
        <div className="scan-title"><h3>{scan.project}</h3><p>{new Date(scan.created_at).toLocaleString()} · {scan.revision || "default branch"}</p></div>
        <div className="scan-downloads">{[["PDF", "pdf"], ["SARIF", "sarif"], ...(hasSbom ? [["SBOM", "sbom.json"]] : [])].map(([label, format]) =>
          <button className="secondary" key={format} onClick={() => onDownload(scan.id, format)}>{label} <FileText size={14}/></button>)}</div>
      </div>
    </section>
    <div className="metrics">
      <Metric label="Total findings" value={rows.length} change="In this scan" icon={Bug} tone="accent"/>
      <Metric label="Critical" value={count("CRITICAL")} change="Fix these first" icon={AlertOctagon} tone="critical"/>
      <Metric label="High" value={count("HIGH")} change="Fix these next" icon={ShieldAlert} tone="warning"/>
      <Metric label="Closed" value={done} change="By current status" icon={CheckCircle2} tone="success"/>
      <Metric label="Scan result" value={scan.status} change={"Scan #" + scan.id} icon={Database} tone="info"/>
    </div>
    <section className="scanner-status">
      <h2 className="section-label">Scanner results</h2>
      <ul>{(scan.results || []).map(r => <li key={r.scanner} className={r.status}>
        <span className={"scan-state " + r.status}>{r.status === "completed" ? "✓ Completed" : r.status === "partial" ? "! Partial" : "✕ Failed"}</span>
        <b>{r.scanner}</b><span className="scan-count">{(r.findings || []).length}<small> findings</small></span>
        {r.status !== "completed" && r.error && <small className="scan-error">{r.error.slice(-300)}</small>}
      </li>)}</ul>
    </section>
    <section className="panel distribution">
      <div className="panel-heading"><div><h3>Findings by severity</h3><p>All findings in this scan</p></div></div>
      {severities.map(([name, color]) => <div className="severity-row" key={name}>
        <span><i style={{ background: color }}/>{name[0] + name.slice(1).toLowerCase()}</span><b>{count(name)}</b>
        <div className="mini-track"><i style={{ width: (rows.length ? count(name) / rows.length * 100 : 0) + "%", background: color }}/></div>
      </div>)}
    </section>
    <section className="panel findings-panel">
      <div className="panel-heading"><div><h3>Findings in this scan</h3><p>{shown.length} of {rows.length} shown</p></div></div>
      <div className="table-tools">
        <div className="searchbox"><Search size={15}/><input aria-label="Search findings" placeholder="Search title, file, scanner…" value={query} onChange={e => setQuery(e.target.value)}/></div>
        <select aria-label="Severity filter" value={filter} onChange={e => setFilter(e.target.value)}><option>All</option>{severities.map(([name]) => <option key={name}>{name}</option>)}</select>
      </div>
      {rows.length === 0
        ? <div className="compact-empty">{scan.status === "completed" ? "This scan found no problems." : "No findings were reported. Check the scanner results above, because not every scanner finished."}</div>
        : <FindingsTable rows={shown} hasAnyFindings onStatusChange={onStatusChange} onViewDetails={onViewDetails}/>}
    </section>
  </>;
}
