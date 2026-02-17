# Product Requirements Document: InfraSage (Immediate Implementation)

## 1. System Overview
[cite_start]InfraSage is an AI-native DevSecOps framework that converts Natural Language to Terraform IaC, enforces security compliance, and manages drift[cite: 26, 27].

## 2. Architecture Components (Strict Adherence to Report)
[cite_start]The system must be modular and follow the "InfraSage Framework" workflow[cite: 5, 316]:
1.  [cite_start]**NL -> IaC Engine:** Uses an LLM (simulating the fine-tuned Qwen1.5-4B [cite: 369]) to generate `main.tf`.
2.  [cite_start]**Security Engine:** Runs static analysis using Checkov, tfsec, and OPA policy checks on the generated code[cite: 54, 55].
3.  [cite_start]**GitOps Simulator:** Simulates the Digger + GitHub Actions pipeline [cite: 39] to "plan" and "apply" changes.
4.  [cite_start]**Observability Module:** Simulates Prometheus metrics and Anomaly Detection alerts[cite: 40, 46, 47].

## 3. Functional Requirements
* **FR1 (Prompt Parsing):** User inputs "Create an S3 bucket...". [cite_start]System uses Jinja2 templates [cite: 345] to format the prompt for the model.
* **FR2 (Code Generation):** Output valid HCL (Terraform) code.
* **FR3 (Security Scan):** Automatically run a security check. [cite_start]If tools (Checkov) are missing, mock the *exact JSON output format* shown in the report [cite: 641] to demonstrate functionality.
* [cite_start]**FR4 (Drift Detection):** Compare a "Live State" (simulated) vs. "Desired State" and flag discrepancies[cite: 62].
* **FR5 (Dashboard):** A UI to view the Chat, Code, Security Results, and Monitoring Graphs.

## 4. Technical Stack (Constraints)
* **Frontend/UI:** Streamlit (Python) - for speed and visualization.
* **Backend Logic:** Python `subprocess` to run Terraform/Checkov commands.
* **AI Model:** Use an available API (OpenAI/Anthropic/HuggingFace) configured to *act* as the fine-tuned DevOps model.
* [cite_start]**Data Handling:** Use JSON for passing messages and logs[cite: 637].

## 5. UI Layout
* [cite_start]**Tab 1: InfraSage CLI/Chat:** The NL interface[cite: 29].
* [cite_start]**Tab 2: Security Report:** Display JSON/Table results from Checkov/tfsec[cite: 641].
* [cite_start]**Tab 3: GitOps Pipeline:** Visual logs of "Plan -> Validate -> Apply" [cite: 56-60].
* [cite_start]**Tab 4: Observability:** Graphs showing Drift Events and Anomaly Scores[cite: 67].