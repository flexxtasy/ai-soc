# AI-SOC

**An AI-triaged Security Operations Center on a self-hosted homelab.**

Alerts pile up. Humans drown. AI-SOC is a pipeline that turns raw Wazuh
detection events into triaged, correlated incidents with a proposed fix — and
puts a human in the loop to approve it. It runs entirely on hardware I own:
no per-token cloud bill, no data leaving the lab.

## The idea

Most homelabs stop at "it runs." Most LLM demos stop at "it chats." AI-SOC is
both, wired together as a security pipeline:

```
  Wazuh (sensors)          local LLM (analyst)         agents (responders)
  logs, rules, alerts  ->   triage, correlate,     ->   act on approved
  detection events          summarize, propose          incidents
                                   |
                                   v
                          human approves / edits
                                   |
                                   v
                    dashboards + incident notes
```

- **Sensors** — Wazuh SIEM/XDR collects and rules over logs from the lab.
- **Analyst** — a local LLM (Strata / NemoChonk) reads the alert stream,
  correlates related events, and writes a short triage: severity, likely
  cause, recommended action.
- **Responders** — specialist agents (one lane each) carry out approved
  actions.
- **Operator view** — living dashboards and incident notes, searchable.

## Why it's different

- **Local-first.** The analyst is a model I serve myself, so triage costs
  nothing per call and nothing leaves the network.
- **A pipeline, not a chatbot.** Each stage has a job and an output the next
  stage consumes.
- **Human-in-the-loop.** The model proposes; a human disposes.

## Status

Scaffolded 2027-01-01. Sensors (Wazuh) are deployed; the analyst triage slice
is the first working piece. Roadmap below.

- [x] Repo + architecture
- [x] Wazuh sensor layer deployed (single-node Docker)
- [ ] First triage slice: Wazuh alerts -> local LLM summary
- [ ] Correlation across related alerts
- [ ] Responder agents on approved actions
- [ ] Operator dashboards

## Related

- [Homelab](https://github.com/flexxtasy/Homelab) — the infrastructure this sits on
- [Argus](https://github.com/flexxtasy/argus) — observing/witness tooling
- [Personal-Local-AI-Stack](https://github.com/flexxtasy/Personal-Local-AI-Stack) — the local inference stack
- [ARTEX](https://github.com/BaaRai/ARTEX) — upstream contribution target

## Skills demonstrated

- Security operations: SIEM/XDR deployment, log analysis, alert triage
- Local LLM serving and prompt pipeline design
- Agent orchestration and human-in-the-loop workflows
- Self-hosted infrastructure (Proxmox, pfSense, Docker, Tailscale)
