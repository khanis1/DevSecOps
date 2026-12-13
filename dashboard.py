import streamlit as st
import json
from datetime import datetime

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

def load_findings_from_file(filename: str = "findings_log.json") -> List[SecurityFinding]:
    try:
        with open(filename, 'r') as f:
            data = json.load(f)
            return [SecurityFinding(**item) for item in data]
    except FileNotFoundError:
        return []
    except json.JSONDecodeError:
        return []

def save_findings_to_file(findings: List[SecurityFinding], filename: str = "findings_log.json"):
    data_to_save = [finding.to_dict() for finding in findings]
    with open(filename, 'w') as f:
        json.dump(data_to_save, f, indent=4)
    st.success(f"✅ Successfully saved {len(findings)} findings to '{filename}'")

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

def compare_scans(current_findings: List[SecurityFinding], previous_findings: List[SecurityFinding]) -> Dict[str, List[SecurityFinding]]:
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

def create_pdf_report(comparison_data: Dict[str, List[Dict[str, str]]], output_filename: str = "DevSecOps_Change_Report.pdf"):
    st.success(f"PDF Report Generation Triggered! (File '{output_filename}' would be downloaded.)")


st.set_page_config(layout="wide", page_title="DevSecOps Platform Dashboard")
st.title("🛡️ Custom DevSecOps Platform")
st.markdown("A platform to monitor code changes and security posture over time.")
st.markdown("---")

st.sidebar.header("⚙️ Platform Controls")
repo_url = st.sidebar.text_input("Repository URL (e.g., https://github.com/user/repo)", value="https://github.com/torvalds/linux.git")
scan_button = st.sidebar.button("▶️ Run New Scan")

if scan_button:
    st.header("🔍 Initiating Scan...")
    
    # 1. Run the scan
    new_findings = run_repository_scan("./sample_code", r"API_KEY = '.*'")
    
    if new_findings:
        st.success(f"Scan Complete! Found {len(new_findings)} new finding(s).")
        
        # 2. Load Historical Data
        previous_findings = load_findings_from_file("findings_log.json")
        
        if previous_findings:
            # 3. Compare Scans
            comparison = compare_scans(new_findings, previous_findings)
            
            # 4. Display Results (Dashboard)
            st.header("📊 Change Detection Report")
            
            st.subheader("🔥 NEW FINDINGS (Requires Attention)")
            if comparison['new']:
                for f in comparison['new']:
                    st.markdown(f"- **[{f.severity}] {f.finding_type}** in `{f.file}`: {f.message}")
            else:
                st.info("No new security findings detected in this scan.")

            st.subheader("🗑️ RESOLVED FINDINGS (Cleaned Up)")
            if comparison['resolved']:
                for f in comparison['resolved']:
                    st.markdown(f"- **[{f.severity}] {f.finding_type}** in `{f.file}`")
            else:
                st.info("No findings have been resolved.")

            st.subheader("🔄 UNCHANGED FINDINGS (Monitoring Required)")
            if comparison['unchanged']:
                for f in comparison['unchanged']:
                    st.markdown(f"- **[{f.severity}] {f.finding_type}** in `{f.file}`")
            else:
                st.info("All existing findings are unchanged.")

            # 5. Save the new combined set
            all_findings_to_save = comparison['new'] + comparison['unchanged']
            save_findings_to_file(all_findings_to_save)

            # 6. Trigger PDF Report
            st.markdown("---")
            st.subheader("📄 Generate Report")
            create_pdf_report(comparison, "DevSecOps_Change_Report.pdf")

        else:
            st.warning("No historical data found. This is the very first scan.")
            save_findings_to_file(new_findings)
    else:
        st.warning("Scan failed or returned no findings. Check logs.")

if __name__ == "__main__":
    # NOTE: This application relies on the project structure created in Phase 1
    main()