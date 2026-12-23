# Evaluation results

One block per evaluation run. Scoring rules: see src/ai_soc_analyst/scoring.py.

## qwen3-8b-baseline

Model `qwen3:8b`, think=False, num_ctx=8192, set=dev, commit 7044148, prompts 93590c8f, run 2026-12-23 09:59

| Metric | Result |
|---|---|
| Alerts scored | 20 |
| Verdict accuracy (exact) | 10/20 (50%) |
| Detection rate (attacks called malicious) | 10/10 (100%) |
| Escalation rate (attacks malicious or suspicious) | 10/10 (100%) |
| Missed attacks (called benign) | 0 |
| False-alarm rate (benign escalated) | 10/10 (100%) |
| Benign correctly closed | 0/10 (0%) |
| Severity match (attacks) | 7/10 (70%) |
| MITRE match (attacks) | 10/10 (100%) |
| Extra MITRE techniques per alert | 1.4 |
| Sent to manual review | 1/20 (5%) |
| Average seconds per alert | 52 |
