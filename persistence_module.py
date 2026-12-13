import json
from typing import List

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
    print(f"SUCCESS: Successfully saved {len(findings)} findings to '{filename}'")