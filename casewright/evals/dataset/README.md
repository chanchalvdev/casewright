# Alert eval set

`alerts.jsonl` holds 199 labelled alerts that `make eval` runs through the
whole rules-first pipeline (Sigma rules, then the LLM). The pipeline is scored
on the verdict an analyst acts on, not only on the LLM's label.

| | Count |
|---|---|
| Attacks (`category: attack`) | 114 |
| Benign noise (`benign_noise`): cron, logins, package updates | 38 |
| Attack-lookalike benign activity (`benign_tricky`): admin PowerShell, an authorised scanner, Intune encoded commands, Ansible `become` | 47 |
| Smoke subset (`smoke: true`), run on every PR | 20 (12 attacks, 8 benign) |

## Sources

| `source` prefix | Count | What it is |
|---|---|---|
| `casewright:` | 106 | Non-adversarial cases from the older classifier set (`../dataset.jsonl`), now with a verdict, a severity and a technique |
| `otrf:` | 51 | Real Windows Sysmon and Security events from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT licence), trimmed to the fields an analyst reads |
| `synthetic:` | 42 | Hand-written benign activity (`handwritten.jsonl`) |

`build.py` regenerates the file. It downloads the OTRF captures it needs
(cached in `.otrf-cache/`, git-ignored), picks the event that shows each
technique, and merges the three sources:

```bash
python3 evals/dataset/build.py            # writes alerts.jsonl
```

## Labels

| Field | Values |
|---|---|
| `verdict` | `malicious` · `benign` |
| `severity` | `P1`–`P5`; benign is always `P5` |
| `mitre` | a current ATT&CK technique ID, or empty for benign |
| `labeled_by` | `otrf` (the dataset's own technique tag) · `rule` (a built-in Sigma rule's tag) · `claude` (AI-drafted) · `human` |

MITRE IDs follow ATT&CK v18: revoked IDs such as `T1562.001` became `T1685`.
The scorer maps revoked IDs to their replacements on both sides, so an old ID
from the model still counts.

**Review needed.** 143 labels are AI-drafted (`labeled_by: claude`). The
verdicts are uncontroversial; severities and techniques are judgement calls.
Review them, set `labeled_by` to `human`, and re-baseline
`../alerts-threshold.json` afterwards.
