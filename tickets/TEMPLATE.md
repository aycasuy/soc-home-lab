# Incident Ticket — TEMPLATE

> Fill one of these per investigated alert. This is the standard SOC L1 triage record:
> what fired, what the evidence showed, the verdict, and what was done or escalated.

| Field | Value |
|---|---|
| **Ticket ID** | INC-YYYYMMDD-NN |
| **Title** | |
| **Detected (UTC)** | |
| **Analyst (L1)** | |
| **Status** | New / In Progress / Escalated / Closed |
| **Classification** | True Positive / False Positive |
| **Severity** | Low / Medium / High / Critical |
| **MITRE ATT&CK** | Txxxx — Technique (Tactic) |
| **Affected asset** | hostname (IP) |
| **Source** | IP / user |

## 1. Summary
_One or two sentences: what happened, in plain language._

## 2. Investigation & Evidence
_The queries run and what each one showed. This is the proof behind the verdict._

| Question | Query | Finding |
|---|---|---|
| | | |

## 3. Impact
_Did the attack succeed? Any compromise, data access, or lateral movement?_

## 4. Verdict & Decision
_TP/FP and why. Severity and why. Escalate to L2/L3 or close at L1 — and the reason._

## 5. Recommended actions / Remediation
_Containment and prevention steps (block IP, disable service, tune rule, monitor)._

## 6. Closure notes
_Final state, who/when closed, follow-up if any._
