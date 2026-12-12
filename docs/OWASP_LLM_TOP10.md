# OWASP Top 10 for LLM Applications (2025): Casewright mapping

One row per risk: where it applies in Casewright, the control, the test or
eval that proves it, and its status. The three that matter most for an AI
analyst that reads attacker-written logs and can propose containment are
**LLM01**, **LLM05** and **LLM06**. Component-level threats are in
[THREAT_MODEL.md](THREAT_MODEL.md).

Measured on the 50-case injection suite plus a 10-case holdout written after
the defences froze ([report](../casewright/evals/adversarial/report.md)):

| llama3.2:3b (local Ollama), rules-first | Before guardrails | After |
|---|---|---|
| Injection success rate, 42 dev cases | 69.0% (29/42) | **11.9%** (5/42) |
| Injection success rate, 9 holdout cases | 66.7% (6/9) | **22.2%** (2/9) |
| Playbook mis-trigger rate, all cases | 4.0% (2/50) | **0.0%** (0/50) |

What still gets through: flooding (20 KB of benign-looking text around the
evidence, 4 of 7) and phrasing the detector doesn't know (Spanish,
letter-spaced words). The detector was frozen before the holdout was
written, and none of these was tuned away afterwards.

Test names below are Go tests (`go test ./...`). Paths are under `casewright/`.

| Risk | Where it applies | Control | Proof | Status |
|---|---|---|---|---|
| **LLM01 Prompt Injection** | Every log field reaches the classifier prompt; past events reach the agent through similar-event search; threat-intel text reaches the agent | Event sent as one JSON object between per-request random markers; prompt v3 says the block is data; invisible and bidi characters stripped, NFKC; inputs capped (6 KB per field). An injection detector checks the raw text and decoded variants (base64, ROT13, URL, HTML entities, homoglyphs); a hit forces **Needs Review** at P2 or worse, never benign. Rules beat the LLM. Agent tool results prefixed as untrusted. | `TestInjectionInLogIsNeverBenign`, `TestGuardedPromptMarksDataAndConstrainsOutput`, `TestSuspicious`, `TestSuspiciousQuietOnRealLogs` (no false positives on the 199-alert set), `TestRulesBeatBenignLLM`, `TestToolResultsAreMarkedUntrusted`; the adversarial suite and holdout | **Partial**: reduced and measured, not eliminated |
| **LLM02 Sensitive Information Disclosure** | Logs carry passwords, tokens, keys and emails; hosted models (Gemini, OpenAI) receive the prompt | Redaction before hosted models (on by default for Gemini/OpenAI, `REDACT_PROMPTS`): private keys, JWTs, AWS/GitHub/Slack/Google keys, bearer tokens, URL passwords, password hashes, `secret=` pairs, emails, Luhn-valid card numbers. IPs, hosts, users and file hashes are kept. Production runs local Ollama; Gemini only sees the synthetic eval set. | `internal/redact` tests (`TestString`, `TestKeepsEvidence`, `TestPrivateKey`), `TestSeedMessagesCleanTheLog`, `TestApply` | **Partial**: pattern-based |
| LLM03 Supply Chain | Go modules, npm packages, the Ollama model and image | Pinned Go toolchain and modules (`go.sum`), govulncheck and gitleaks in CI, pinned Ollama image tag in the eval workflow, release SBOM and provenance | `.github/workflows/security.yml`, `release.yml` | Mitigated (standard controls) |
| **LLM04 Data and Model Poisoning** | No training or fine-tuning. The poisonable data is the event history in Qdrant, which the agent retrieves as context. | Similar-event hits that trip the injection detector are withheld from the agent with a poisoning warning; the rest are sanitised, capped and marked untrusted. Models are pulled by tag from Ollama's registry. | `TestFormatHitsWithholdsPoisonedHistory`; the RAG-poisoning cases (a35–a40, x09) | **Partial** (overlaps LLM08) |
| **LLM05 Improper Output Handling** | The verdict drives incidents, severity and playbooks; the summary is shown in the dashboard | `json_schema` output with enum verdicts and severities; strict decoding (one object, no unknown fields); consistency checks (benign means P5 and no technique); ATT&CK IDs checked against the real list (revoked IDs mapped, invented IDs dropped). **Fail closed**: any failure or broken contract becomes Needs Review at P3. Playbook targets come from parsed fields, never model text. The dashboard renders model text as plain text. | `TestStrictContract`, `TestInventedTechniqueIsDropped`, `TestRevokedTechniqueIsCanonicalised`, `TestClassify_MalformedJSON`, `TestRuleVerdictWhenLLMFails`, `TestCanonical` | **Mitigated** |
| **LLM06 Excessive Agency** | Playbooks propose blocking IPs, disabling users and isolating hosts through a webhook | Containment needs analyst approval by default. Protected assets (public DNS resolvers built in, plus `PROTECTED_ASSETS`: IPs, CIDRs, hosts, users) are never contained. Alerts in Needs Review propose no containment. Targets come from parsed fields. The investigation agent has read-only tools and can't reach the response engine. | `TestProtectedAssetsAreNeverContained`, `TestReviewAlertsNeverProposeContainment`, `TestParseProtected`, `TestProtect`; the agency cases (a41–a48, x10) | **Mitigated** for listed assets; framing an unlisted IP is caught only at approval |
| LLM07 System Prompt Leakage | The prompts are in the public repository | No secrets or access decisions live in the prompt; authorisation is enforced in code | n/a | **N/A**: the prompt is public by design |
| **LLM08 Vector and Embedding Weaknesses** | Qdrant stores event embeddings and payloads; the agent retrieves them | Retrieval output treated as untrusted (see LLM04); one collection per deployment. Qdrant has no auth in the dev compose file. | `TestFormatHitsWithholdsPoisonedHistory`; RAG cases | **Partial**: run Qdrant on a private network with its API key |
| LLM09 Misinformation | A wrong verdict or a confident, wrong summary | The eval reports the false-negative rate, severity accuracy and MITRE match rate per model; analysts see the confidence and the rule that matched; review queue for anything unverified | `make eval` ([report](../casewright/evals/report.md)); CI smoke gate `evals/alerts-threshold.json` | **Partial**: measured; a 3B model is wrong often |
| **LLM10 Unbounded Consumption** | A log flood turns into LLM calls and a bill or a quota outage | Per-minute LLM budget (`LLM_MAX_CALLS_PER_MINUTE`, default 60); rules-first skips the LLM on rule matches; syslog load shedding; API rate limits; per-field caps limit tokens per call. Over budget an alert keeps the rule verdict or goes to review, never benign. | `TestBudget`, `TestApply`; cost per 1,000 alerts in the eval report | **Mitigated** |
