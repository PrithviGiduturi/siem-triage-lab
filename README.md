# Wazuh SIEM & Automated Alert Triage Lab

## What This Project Does
I built this lab to simulate how a small security team or startup monitors its servers and handles security alerts without getting buried in noise. 

Instead of manually clicking through a dashboard to find important alerts, I set up a containerized **Wazuh SIEM** stack locally using Docker and wrote a **Python script** (`triage_alerts.py`) that connects to the SIEM's API, filters out low-priority noise, and prints a clean summary of only Medium, High, and Critical alerts.

## How It Works
1. **The SIEM Stack (Docker):** Runs Wazuh Manager, Wazuh Indexer (OpenSearch), and Wazuh Dashboard in isolated Docker containers with self-signed TLS certificates.
2. **Host Auditing:** Automatically scans the Linux environment against **CIS Benchmarks** (checking things like SSH configuration permissions, SHA-512 password hashing, and `cron`/`at` access restrictions).
3. **Python Triage Script:** Sends a query to the Wazuh Indexer API (`https://localhost:9200`), pulls the most recent alerts with a severity level of **7 or higher**, and formats them into a readable report with rule IDs, timestamps, hostnames, and MITRE ATT&CK tactics when available.

## Tech Used
* **SIEM:** Wazuh (Manager, Indexer, Dashboard)
* **Containers:** Docker & Docker Compose
* **Automation:** Python 3 (`requests` library) & OpenSearch REST API

## How to Run It
1. Spin up the Wazuh single-node Docker stack.
2. Install the required Python library:
   ```bash
   pip3 install requests
