#!/usr/bin/env python3
"""AI-SOC first triage slice.

Pulls recent Wazuh alerts and asks a locally served LLM to triage each one:
severity, likely cause, recommended action. Local-first — no cloud tokens.

Usage:
    WAZUH_PASS=... python3 src/soc_triage.py [--limit N]

If the Wazuh API is unreachable, falls back to a sample alert so the pipeline
can be exercised end-to-end.
"""
import argparse
import json
import os
import sys
import urllib.request

WAZUH_API = os.environ.get("WAZUH_API", "https://127.0.0.1:55000")
WAZUH_USER = os.environ.get("WAZUH_USER", "wazuh-wazuh")
WAZUH_PASS = os.environ.get("WAZUH_PASS", "")
LLM_BASE = os.environ.get("LLM_BASE", "http://127.0.0.1:8080/v1")
LLM_KEY = os.getenv("OLLAMA_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "nemochonk-gsq-rco-iq3_xxs")

SAMPLE_ALERT = {
    "rule": {"id": "5710", "description": "wazuh: Too many sshd auth failures"},
    "agent": {"name": "lab-endpoint", "ip": "10.0.0.44"},
    "timestamp": "2027-01-01T12:00:00Z",
}


def _post(url, payload, headers):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers=headers, method="POST"
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def fetch_alerts(limit):
    """Fetch recent alerts from the Wazuh API; None if unreachable."""
    if not WAZUH_PASS:
        return None
    try:
        import base64

        tok = base64.b64encode(f"{WAZUH_USER}:{WAZUH_PASS}".encode()).decode()
        data = _post(
            f"{WAZUH_API}/alerts",
            {"limit": limit},
            {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
        )
        return data.get("items") or data.get("alerts") or []
    except Exception as e:
        print(f"[wazuh] unreachable ({e}); using sample alert", file=sys.stderr)
        return None


def triage(alert):
    """Ask the local LLM to triage one alert."""
    prompt = (
        "You are a SOC analyst. Triage this Wazuh alert into: severity "
        "(critical/high/medium/low), likely cause, and one recommended action. "
        "Be terse.\n\nAlert:\n" + json.dumps(alert, indent=2)
    )
    data = _post(
        f"{LLM_BASE}/chat/completions",
        {"model": LLM_MODEL, "messages": [{"role": "user", "content": prompt}]},
        {"Authorization": f"Bearer {LLM_KEY}", "Content-Type": "application/json"},
    )
    return data["choices"][0]["message"]["content"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=5)
    args = ap.parse_args()

    alerts = fetch_alerts(args.limit)
    if not alerts:
        alerts = [SAMPLE_ALERT]

    for i, a in enumerate(alerts, 1):
        print(f"=== alert {i} ===")
        try:
            print(triage(a))
        except Exception as e:
            print(f"[llm] triage failed ({e})", file=sys.stderr)


if __name__ == "__main__":
    main()
