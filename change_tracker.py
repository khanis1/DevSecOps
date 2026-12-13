import json
from typing import List, Dict
from datetime import datetime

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
    """Saves findings for a specific project ID."""
    
    # Load existing data
    all_data = load_findings_from_file(filename)
    
    # Update or initialize the list for this project ID
    if project_id not in all_data:
        all_data[project_id] = []
        
    all_data[project_id].extend([finding.to_dict() for finding in findings])
    
    # Save the entire dictionary back to the file
    with open(filename, 'w') as f:
        json.dump(all_data, f, indent=4)
    print(f"SUCCESS: Saved {len(findings)} findings for Project ID: {project_id}")


def compare_scans(project_id: str, current_findings: List[SecurityFinding], previous_findings: List[SecurityFinding]) -> Dict[str, List[SecurityFinding]]:
    """Compares findings for a single project ID."""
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