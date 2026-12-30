# 🛡️ AI SOC Analyst — M1: Scope & Kickoff

*An Autonomous AI System for Cyber Threat Detection, Analysis, and Prioritization*

📅 **Due Date:** December 06, 2026 | 📌 **Milestone:** M1 | 🏷️ **Status:** Approved

[Project milestones](../../README.md#project-milestones) · [Next · M2 architecture](../M2/M2-Architecture-and-Data.md)

> **M4 implementation update.** The approved scope below records the original proposal. M3 implements the rule-based investigation. M4 adds a supervised authentication model and a local decision worksheet. The LLM agent, user history and analyst severity overrides remain design goals. See the [implementation and results](../M4/M4-AI-Integration.md).

## 🎯 1. Approved Topic

Development of an autonomous **AI SOC Analyst** agent designed to assist Blue Team security operations. The system ingests raw security alerts and logs (SIEM / EDR / Authentication logs), correlates security events and enriches indicators against Threat Intelligence feeds, maps attack behaviors to the **MITRE ATT&CK** framework, assesses potential false positives, and outputs prioritized incidents with actionable remediation recommendations.

- **Problem Statement:** Security Operations Centers (SOCs) suffer from severe alert fatigue, extended triage times, and high Mean Time to Respond (MTTR) caused by repetitive manual Tier-1 triage.
- **Proposed Solution:** An LLM-powered agentic pipeline that performs automated, multi-step initial triage and delivers structured, evidence-backed threat assessments.
- **Project Scope:** The system will focus on brute-force authentication attempts, suspicious successful logins, potential credential compromise, and suspicious PowerShell execution.
- **Data Sources:** Simulated and labeled authentication logs, Windows security and PowerShell logs, representative SIEM/EDR alerts, Threat Intelligence APIs (AbuseIPDB or VirusTotal, subject to availability), and the MITRE ATT&CK framework. The dataset will include both malicious and benign scenarios.
- **Detection & Analysis:** The system will combine rule-based detection, event correlation, Threat Intelligence enrichment, and LLM-powered contextual analysis. Risk scores will range from 0 to 100 based on threat severity, supporting evidence, indicator reputation, and event correlation.
- **AI Role:** The AI agent will interpret security events, classify threats, map attack techniques, explain its assessments, and recommend remediation actions. Final operational decisions will remain under human supervision.

## 👥 2. Group Roles & Responsibilities

| Team Member | Role | Core Responsibilities |
| :--- | :--- | :--- |
| **Rony Levy** | **Project Lead & AI Security Architect** | Designing the agent architecture, engineering reasoning prompts, implementing MITRE ATT&CK mapping and risk-scoring logic, managing project milestones, and overseeing evaluation benchmarks. |
| **Noa Cohen** | **Full-Stack & Data Pipeline Engineer** | Building the log ingestion pipeline, integrating Threat Intelligence APIs, developing the analyst dashboard UI, curating simulated attack datasets, and managing storage. |

## 🔍 3. Core Use Case

**Scenario: Automated Triage of a Multi-Stage Credential Compromise & Suspicious PowerShell Execution**

```text
[Raw Security Logs] ──▶ [AI Triage Agent] ──▶ [Threat Intel & MITRE] ──▶ [Prioritized Alert + Playbook] ──▶ [Human Review]
```

1. **Alert Ingestion:** The system ingests a sequence of failed login attempts from external IP addresses targeting an internal corporate account, followed by an off-hours successful authentication and suspicious PowerShell execution.
2. **Correlation & Enrichment:** The AI agent queries available Threat Intelligence feeds for IP reputation, cross-references available user baseline activity, correlates related security events, and identifies potential behavioral anomalies.
3. **Classification & MITRE Mapping:** The agent maps the activity to MITRE ATT&CK techniques `T1110` (Brute Force), `T1059.001` (PowerShell), and, when supported by evidence, `T1078` (Valid Accounts). It calculates a risk score, assigns a severity rating, and assesses potential false positives.
4. **Actionable Output:** Generates a concise incident report featuring a risk score (**100/100** for the M3 offline example), a severity rating (**Critical**), an attack timeline, supporting log evidence, an explanation of the assessment, and recommended containment steps (IP blocking and credential reset, subject to analyst validation). The [M3 report](../../outputs/samples/malicious_report.json) records the example score and severity. The full analyst workflow remains a design goal.
5. **Human-in-the-Loop Validation:** The SOC analyst can review the original log evidence, examine the AI-generated explanations, approve, reject, or modify recommendations, and adjust the incident severity. The system will not independently execute containment or remediation actions.

## 📊 4. Success Criteria

| Metric | Target | Measurement Methodology |
| :--- | :--- | :--- |
| **Classification Accuracy** | **≥ 90%** | Compare alert decisions with ground truth on 60 held-out synthetic cases (35 malicious, 25 benign). Count both `suspicious` and `malicious` as alerts and `benign` as no alert. Evaluate 10 adversarial variants separately. |
| **Threat Detection Recall** | **≥ 90%** | Share of the 35 malicious cases that trigger an alert. Also target at least 95% recall on the ground-truth critical subset. |
| **False Positive Rate** | **≤ 10%** | Share of the 25 benign cases that trigger an alert, including both `suspicious` and `malicious` predictions. |
| **Mean Time to Triage** | **< 15 seconds** | Average end-to-end processing time from raw log ingestion to full structured triage report generation, including external API calls when enabled. |
| **MITRE ATT&CK Mapping Precision** | **≥ 85%** | Percentage of assigned Technique IDs matching manually validated ground-truth annotations. |
| **Explainability & Traceability** | **100%** | Every generated incident report must include direct log evidence and a clear rationale justifying its classification, risk score, and recommendations. |

The benchmark dataset will include both malicious and benign scenarios. Evaluation scenarios will be kept separate from scenarios used for prompt development and system configuration. These targets define the original evaluation plan.

**Evaluation update.** The original 60 cases informed the M4 threshold choice. A second 60-case set was evaluated at the fixed threshold. Ten text variants are scored separately. [Fresh validation](../M4/M4-AI-Integration.md#fresh-validation-with-the-threshold-fixed-at-075) met the recall goals and missed the accuracy and false positive goals. Technique labels are synthetic and human validation is pending.

## 🗂️ 5. Repository Plan

### Repository layout at M4

The original plan grouped the code by responsibility. The prototype keeps those responsibilities in Python modules under [src](../../src) and shares the data and reports across milestones.

| Location | Contents |
|---|---|
| [docs](../../docs) | Scope, architecture, baseline and AI integration in M1–M4 |
| [src/run_triage.py](../../src/run_triage.py) | Normalization, enrichment, correlation, MITRE mapping and scoring |
| [src/m4.py](../../src/m4.py) | Trained detector and combined decision |
| [data](../../data) and [outputs](../../outputs) | Synthetic inputs, separate labels, model, reference reports, results and analyst tools |
| [notebooks](../../notebooks) | M3 and M4 walkthroughs with saved outputs |
| [tests](../../tests) and [checks](../../checks) | Regression tests and independent M3 checks |
| [README](../../README.md) | Setup, dependencies and reproduction commands |

The project lives under `Final-Project/` in [Rony-Levy/CyberAI](https://github.com/Rony-Levy/CyberAI). The original collaboration plan called for feature branches, pull requests and issues.

The project will use simulated or appropriately anonymized security data. API keys and credentials will be managed through environment variables and will not be committed to the repository.

### Additional M4 evaluation

The [timing study](../M4/M4-AI-Integration.md#timing-study) adds 126 synthetic cases with feature combinations absent from training. The [mean-gap experiment](../M4/M4-AI-Integration.md#mean-gap-experiment) treats those cases as development data and repeats the test with 126 new sequences from the same generator. Neither set changes the original 60-case protocol, ten paired variants or second 60-case validation. The experiments do not replace human review.
