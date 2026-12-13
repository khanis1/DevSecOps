import re
from datetime import datetime
from typing import List, Dict, Any

class SecurityFinding:
    def __init__(self, file_path: str, finding_type: str, severity: str, message: str, match_value: str, timestamp: str):
        self.file_path = file_path
        self.finding_type = finding_type
        self.severity = severity
        self.message = message
        self.match_value = match_value
        self.timestamp = timestamp

def secrets_scanner(file_path: str, pattern: str) -> List[SecurityFinding]:
    findings = []
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        matches = re.findall(pattern, content)

        if matches:
            for match in matches:
                finding = SecurityFinding(
                    file_path=file_path,
                    finding_type="Secrets",
                    severity="HIGH",
                    message=f"Potential secret found matching pattern '{pattern}'.",
                    match_value=match,
                    timestamp=datetime.now().isoformat()
                )
                findings.append(finding)
        
    except Exception:
        pass
        
    return findings

def run_multi_project_scan(projects: List[Dict[str, str]], secret_pattern: str) -> Dict[str, List[SecurityFinding]]:
    """
    Scans a list of projects.
    Projects format: [{'id': 'proj_id_1', 'path': './path/to/repo'}, ...]
    Returns a dictionary where keys are project IDs and values are lists of findings.
    """
    all_results: Dict[str, List[SecurityFinding]] = {}

    for project in projects:
        project_id = project['id']
        project_path = project['path']
        print(f"\n--- Scanning Project: {project_id} at {project_path} ---")
        
        findings = []
        try:
            # --- SIMULATION: This is where the real git clone/scan logic would go ---
            # In a real scenario, you would execute: git clone <url> <project_path>
            
            # Mocking findings for demonstration
            if project_path == "./sample_code":
                # Simulate finding a secret in the project
                findings.append(SecurityFinding(
                    file_path="config_A.yaml",
                    finding_type="Secrets",
                    severity="HIGH",
                    message="New secret detected! (Change detected).",
                    match_value="new_secret_456",
                    timestamp=datetime.now().isoformat()
                ))
            
            all_results[project_id] = findings
            print(f"✅ Scan for {project_id} complete. Found {len(findings)} finding(s).")

        except Exception as e:
            print(f"❌ Error scanning project {project_id}: {e}")
            all_results[project_id] = []
            
    return all_results