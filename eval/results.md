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

## qwen35-9b

Model `qwen3.5:9b`, think=False, num_ctx=8192, set=dev, commit 8a8f338, prompts 93590c8f, run 2026-12-23 10:21

| Metric | Result |
|---|---|
| Alerts scored | 20 |
| Verdict accuracy (exact) | 14/20 (70%) |
| Detection rate (attacks called malicious) | 9/10 (90%) |
| Escalation rate (attacks malicious or suspicious) | 10/10 (100%) |
| Missed attacks (called benign) | 0 |
| False-alarm rate (benign escalated) | 5/10 (50%) |
| Benign correctly closed | 5/10 (50%) |
| Severity match (attacks) | 6/10 (60%) |
| MITRE match (attacks) | 10/10 (100%) |
| Extra MITRE techniques per alert | 1.3 |
| Sent to manual review | 4/20 (20%) |
| Average seconds per alert | 57 |

## qwen35-9b-v2

Model `qwen3.5:9b`, think=False, num_ctx=8192, set=dev, commit e9977b8, prompts 763e8820, run 2026-12-23 10:53

| Metric | Result |
|---|---|
| Alerts scored | 20 |
| Verdict accuracy (exact) | 17/20 (85%) |
| Detection rate (attacks called malicious) | 10/10 (100%) |
| Escalation rate (attacks malicious or suspicious) | 10/10 (100%) |
| Missed attacks (called benign) | 0 |
| False-alarm rate (benign escalated) | 3/10 (30%) |
| Benign correctly closed | 7/10 (70%) |
| Severity match (attacks) | 5/10 (50%) |
| MITRE match (attacks) | 10/10 (100%) |
| Extra MITRE techniques per alert | 1.1 |
| Sent to manual review | 0/20 (0%) |
| Average seconds per alert | 58 |

## qwen3-8b-v2 (v2 context, qwen3:8b)

Model `qwen3:8b`, think=False, num_ctx=8192, set=dev, commit c975743, prompts 763e8820, run 2026-12-23 11:19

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
| Sent to manual review | 0/20 (0%) |
| Average seconds per alert | 50 |

## qwen35-9b-v2-repeat

Model `qwen3.5:9b`, think=False, num_ctx=8192, set=dev, commit c975743, prompts 763e8820, run 2026-12-23 13:24

| Metric | Result |
|---|---|
| Alerts scored | 20 |
| Verdict accuracy (exact) | 17/20 (85%) |
| Detection rate (attacks called malicious) | 10/10 (100%) |
| Escalation rate (attacks malicious or suspicious) | 10/10 (100%) |
| Missed attacks (called benign) | 0 |
| False-alarm rate (benign escalated) | 3/10 (30%) |
| Benign correctly closed | 7/10 (70%) |
| Severity match (attacks) | 5/10 (50%) |
| MITRE match (attacks) | 10/10 (100%) |
| Extra MITRE techniques per alert | 1.3 |
| Sent to manual review | 2/20 (10%) |
| Average seconds per alert | 51 |

## test-qwen35-9b-v2

Model `qwen3.5:9b`, think=False, num_ctx=8192, set=test, commit 4f4985a, prompts 763e8820, run 2026-12-24 18:22

| Metric | Result |
|---|---|
| Alerts scored | 17 |
| Verdict accuracy (exact) | 15/17 (88%) |
| Detection rate (attacks called malicious) | 10/11 (91%) |
| Escalation rate (attacks malicious or suspicious) | 11/11 (100%) |
| Missed attacks (called benign) | 0 |
| False-alarm rate (benign escalated) | 1/6 (17%) |
| Benign correctly closed | 5/6 (83%) |
| Severity match (attacks) | 6/11 (55%) |
| MITRE match (attacks) | 11/11 (100%) |
| Extra MITRE techniques per alert | 1.1 |
| Sent to manual review | 1/17 (6%) |
| Average seconds per alert | 58 |
