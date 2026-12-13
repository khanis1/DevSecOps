"""Streamlit UI for repository scanning, historical comparisons, and PDF exports."""
from __future__ import annotations

import streamlit as st
import pandas as pd

from report_generator import build_pdf
from scanner_engine import clone_and_scan, compare_scans
from storage import initialize, latest_findings, list_projects, save_scan

st.set_page_config(page_title="DevSecOps Security Platform", page_icon="🛡️", layout="wide")
initialize()
st.title("🛡️ DevSecOps Security Platform")
st.caption("Repository secret scanning · Finding lifecycle · Historical snapshots")

with st.sidebar:
    st.header("New repository scan")
    repository_url = st.text_input("Git repository URL", placeholder="https://github.com/owner/repository.git")
    branch = st.text_input("Branch (optional)", placeholder="main")
    run_scan = st.button("▶ Run security scan", type="primary", use_container_width=True)
    st.divider()
    st.caption("Only allowlisted Git hosts are accepted. Do not put access tokens in repository URLs.")

if run_scan:
    if not repository_url.strip():
        st.error("Enter a repository URL.")
    else:
        normalized_url = repository_url.strip()
        try:
            with st.spinner("Cloning repository and scanning files…"):
                current_findings, revision = clone_and_scan(normalized_url, branch.strip() or None)
                previous_findings = latest_findings(normalized_url)
                comparison = compare_scans(current_findings, previous_findings)
                save_scan(normalized_url, revision, current_findings)
            st.session_state["last_report"] = {
                "url": normalized_url, "revision": revision, "comparison": comparison,
                "total": len(current_findings),
            }
            st.success(f"Scan completed: {len(current_findings)} potential finding(s).")
        except Exception as exc:
            st.error(f"Scan failed: {exc}")

projects = list_projects()
latest_total = sum(project.get("findings") or 0 for project in projects)
col1, col2, col3 = st.columns(3)
col1.metric("Repositories tracked", len(projects))
col2.metric("Findings in latest scans", latest_total)
col3.metric("Total scan runs", sum(project["scan_count"] for project in projects))

st.subheader("Tracked repositories")
if projects:
    st.dataframe(pd.DataFrame(projects), use_container_width=True, hide_index=True)
else:
    st.info("No repositories scanned yet. Add a Git repository from the sidebar.")

report = st.session_state.get("last_report")
if report:
    st.divider()
    st.subheader("Latest scan change detection")
    comparison = report["comparison"]
    m1, m2, m3 = st.columns(3)
    m1.metric("New", len(comparison["new"]))
    m2.metric("Resolved", len(comparison["resolved"]))
    m3.metric("Unchanged", len(comparison["unchanged"]))
    for category, heading in (("new", "New findings"), ("resolved", "Resolved findings"),
                              ("unchanged", "Unchanged findings")):
        with st.expander(f"{heading} ({len(comparison[category])})", expanded=category == "new"):
            rows = [item.to_dict() if hasattr(item, "to_dict") else item for item in comparison[category]]
            if rows:
                st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            else:
                st.caption("No findings in this category.")
    pdf_bytes = build_pdf(report["url"], report["revision"], comparison)
    st.download_button("⬇ Download PDF report", data=pdf_bytes,
                       file_name="DevSecOps_Change_Report.pdf", mime="application/pdf")

st.caption("Scope: lightweight secret-pattern scanning. This is not a full SAST, SCA, container, or IaC security assessment.")
