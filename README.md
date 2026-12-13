# 🛡️ Custom DevSecOps Platform

This repository hosts a Minimum Viable Product (MVP) for a custom DevSecOps platform designed to automate security scanning, track code changes, and provide centralized reporting.

## ✨ Features

*   **Source Code Integration:** Clones a specified Git repository to begin scanning.
*   **Secrets Scanning (SAST):** Detects hardcoded secrets (API keys, credentials) in code and configuration files.
*   **Change Detection Engine:** Compares current scan results against historical logs to report only **New, Resolved, or Unchanged** findings.
*   **Dynamic Reporting:** Generates a detailed, exportable PDF report of all scan activity.
*   **Interactive Dashboard:** A Streamlit web application for viewing all security metrics in real-time.

## 🚀 Getting Started

### Prerequisites

*   Python 3.8+
*   Git
*   A GitHub Account

### Installation

1.  **Clone the Repository:**
    ```bash
    git clone git@github.com:khanis1/DevSecOps.git
    cd DevSecOps
    ```
2.  **Install Dependencies:** This project requires Python libraries for the dashboard and reporting.
    ```bash
    pip install streamlit reportlab
    ```

### ⚙️ Running the Platform

#### 1. Running the Backend Scanner (For script testing)
You can test the core scanning logic directly from your terminal:
```bash
python scanner_engine.py