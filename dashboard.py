import streamlit as st
import json
from datetime import datetime
from typing import List, Dict, Any

# --- CORE DATA MODEL ---
class SecurityFinding:
    def __init__(self, file_path: str, finding_type: str, severity: str, message: str, match_value: str, timestamp: str):
        self.file_path = file_path
        self.finding_type = finding_type
        self.severity = severity
        self.message = message
        self.match_value = match_value
        self.timestamp = timestamp

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file_path,
            "type": self.finding_type,
            "severity": self.severity,
            "message": self.message,
            "match_value": self.match_value,
            "timestamp": self.timestamp
        }

def load_findings_from_file(filename: str = "findings_log.json") -> Dict[str, List[SecurityFinding]]:
    try:
        with open(filename, 'r') as f:
            data = json.load(f)
            return {pid: [SecurityFinding(**item) for item in findings] for pid, findings in data.items()}
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError:
        return {}

def save_findings_to_file(project_id: str, findings: List[SecurityFinding], filename: str = "findings_log.json"):
    data_to_save = [finding.to_dict() for finding in findings]
    
    # Load existing data
    all_data = load_findings_from_file(filename)
    
    # Update or initialize the list for this project ID
    if project_id not in all_data:
        all_data[project_id] = []
        
    all_data[project_id].extend([finding.to_dict() for finding in findings])
    
    # Save the entire dictionary back to the file
    with open(filename, 'w') as f:
        json.dump(all_data, f, indent=4)
    st.success(f"✅ Successfully saved {len(findings)} findings for Project ID: {project_id}")


def run_repository_scan(project_path: str, secret_pattern: str) -> List[SecurityFinding]:
    st.info(f"Simulating Git Clone and Scan on: {project_path}")
    
    if project_path == "./sample_code":
        return [
            SecurityFinding(
                file_path="config_A.yaml",
                finding_type="Secrets",
                severity="HIGH",
                message="New secret detected! (Change detected).",
                match_value="new_secret_456",
                timestamp=datetime.now().isoformat()
            ),
            SecurityFinding(
                file_path="main.py",
                finding_type="Code_Quality",
                severity="MEDIUM",
                message="Function 'process_data' has high cyclomatic complexity.",
                match_value="process_data",
                timestamp=datetime.now().isoformat()
            )
        ]
    return []

def compare_scans(project_id: str, current_findings: List[SecurityFinding], previous_findings: List[SecurityFinding]) -> Dict[str, List[SecurityFinding]]:
    current_map = {f.file_path: f for f in current_findings}
    previous_map = {f.file_path: f for f in previous_findings}

    new_findings = []
    resolved_findings = []
    unchanged_findings = []

    for file_path, current_finding in current_map.items():
        if file_path not in previous_map:
            new_findings.append(current_finding)
        elif previous_map[file_path].to_dict() != current_finding.to_dict():
            new_findings.append(current_finding) 
        else:
            unchanged_findings.append(current_finding)

    for file_path, prev_finding in previous_map.items():
        if file_path not in current_map:
            resolved_findings.append(prev_finding)

    return {
        "new": new_findings,
        "resolved": resolved_findings,
        "unchanged": unchanged_findings
    }


def create_pdf_report(comparison_data: Dict[str, List[Dict[str, str]]], project_id: str, output_filename: str = "DevSecOps_Change_Report_{}.pdf".format(project_id)):
    # MOCK: In a real environment, this would use the ReportLab function.
    st.success(f"PDF Report Generation Triggered for Project {project_id}! (File '{output_filename}' would be downloaded.)")


# =====================================================================
# STREAMLIT APPLICATION LAYOUT
# =====================================================================
st.set_page_config(layout="wide", page_title="DevSecOps Platform Dashboard")
st.title("🛡️ Custom DevSecOps Platform")
st.markdown("A platform to monitor code changes and security posture over time across multiple projects.")
st.markdown("---")

# --- Sidebar Controls ---
st.sidebar.header("⚙️ Platform Controls")
project_ids = st.sidebar.multiselect(
    "Select Projects to Scan:",
    options=["proj_1", "proj_2"], # Placeholder IDs
    default=["proj_1"]
)
scan_button = st.sidebar.button("▶️ Run New Scan")

# --- Main Content Area ---
if scan_button and project_ids:
    st.header("🔍 Initiating Multi-Project Scan...")
    
    # 1. Run the scan (Iterates over all selected projects)
    secret_pattern = r"API_KEY = '.*'"
    all_scan_results = {}
    
    for project_id in project_ids:
        # In a real app, you would look up the project path here based on project_id
        project_path = "./sample_code" if project_id == "proj_1" else "./other_project"
        
        all_scan_results[project_id] = run_repository_scan(project_path, secret_pattern)
    
    if all_scan_results:
        st.success("All selected projects scanned successfully.")
        
        # 2. Compare Scans for each project
        comparison_results = {}
        for project_id in project_ids:
            current_findings = all_scan_results.get(project_id, [])
            previous_findings = load_findings_from_file("findings_log.json").get(project_id, [])
            
            if previous_findings:
                comparison_results[project_id] = compare_scans(project_id, current_findings, previous_findings)
            else:
                comparison_results[project_id] = {"new": current_findings, "resolved": [], "unchanged": []}

        # 3. Display Results (Dashboard)
        st.header("📊 Change Detection Report")
        
        for project_id in project_ids:
            st.subheader(f"📂 Project: {project_id}")
            
            comp = comparison_results.get(project_id, {"new": [], "resolved": [], "unchanged": []})

            st.markdown("---")
            
            st.subheader("🔥 NEW FINDINGS (Requires Attention)")
            if comp['new']:
                for f in comp['new']:
                    st.markdown(f"- **[{f.severity}] {f.finding_type}** in `{f.file}`: {f.message}")
            else:
                st.info("No new security findings detected.")

            st.subheader("🗑️ RESOLVED FINDINGS (Cleaned Up)")
            if comp['resolved']:
                for f in comp['resolved']:
                    st.markdown(f"- **[{f.severity}] {f.finding_type}** in `{f.file}`")
            else:
                st.info("No findings have been resolved.")

            st.subheader("🔄 UNCHANGED FINDINGS (Monitoring Required)")
            if comp['unchanged']:
                for f in comp['unchanged']:
                    st.markdown(f"- **[{f.severity}] {f.finding_type}** in `{f.file}`")
            else:
                st.info("All existing findings are unchanged.")

            # 5. Save the new combined set for this project
            all_findings_to_save = comp['new'] + comp['unchanged']
            save_findings_to_file(project_id, all_findings_to_save)

            # 6. Trigger PDF Report for this project
            st.markdown("---")
            st.subheader("📄 Generate Report")
            create_pdf_report(comp, f"DevSecOps_Change_Report_{project_id}.pdf")

    else:
        st.warning("Scan failed or returned no findings. Check logs.")