# AI-SOC Architecture

Four layers, each with one job and a hand-off to the next.

## 1. Sensors — Wazuh

Wazuh SIEM/XDR runs as a single-node Docker stack (manager, indexer,
dashboard) on the workstation. It collects logs, applies rules, and raises
alerts. This is the raw signal layer. It produces **events**, not conclusions.

## 2. Analyst — local LLM

A locally served model (Strata / NemoChonk) reads the alert stream and does
the first-pass triage:

- **Correlate** related events into one incident.
- **Summarize** severity, likely cause, and blast radius.
- **Propose** a recommended action.

The analyst never acts on its own; it writes a triage note and hands off.

## 3. Responders — agents

Specialist agents, one lane each, carry out **approved** actions: restart a
service, block an IP, snapshot a VM, open a ticket. Each action is logged so
the incident note is auditable.

## 4. Operator view — dashboards

Living dashboards and incident notes, searchable and timestamped. The human
reviews, approves, or overrides. This is where the loop closes.

## Data flow

```
Wazuh events -> analyst triage note -> human approval -> responder action
                                        |
                                        +-> incident note + dashboard row
```

## Design rules

- **Local-first.** No per-token cloud billing; nothing leaves the network.
- **One job per layer.** Sensors detect, analyst triages, responders act,
  operators decide. No layer does another's job.
- **Human in the loop.** The model proposes; the human disposes.
- **Auditable.** Every triage and action is recorded with a timestamp.
