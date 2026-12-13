import json
from typing import List, Dict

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