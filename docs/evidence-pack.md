# Second Look evidence pack

## Lifecycle overview

Second Look checks messages for scam signals and explains what to do next. Its web and Telegram clients share a detector that combines local rules with an LLM assessment when available. Telegram can also alert a linked guardian. The [evidence log](evidence-log.md#task-log) records each task’s Codex surface, model, effort, rationale, and outcome.

| Stage | What shipped | Key merged PRs |
| --- | --- | --- |
| [1. Understand](stages/01-understand.md) | Researched scam types, manipulation tactics, and labelled public datasets. | [#19](https://github.com/raghavtalwar7/Scam-Detector/pull/19) |
| [2. Plan](stages/02-plan.md) | Turned the spec into four weekly milestones and 18 issues with acceptance criteria. | [#20](https://github.com/raghavtalwar7/Scam-Detector/pull/20), [#43](https://github.com/raghavtalwar7/Scam-Detector/pull/43) |
| [3. Design](stages/03-design.md) | Specified the shared response contract, scoring, and exact quotes. Refined the web and Telegram verdict layouts. | [#24](https://github.com/raghavtalwar7/Scam-Detector/pull/24), [#45](https://github.com/raghavtalwar7/Scam-Detector/pull/45), [#46](https://github.com/raghavtalwar7/Scam-Detector/pull/46), [#49](https://github.com/raghavtalwar7/Scam-Detector/pull/49) |
| [4. Build](stages/04-build.md) | Shipped the web MVP, Telegram bot, guardian alerts, screenshot checks, and India-first coverage. | [#25](https://github.com/raghavtalwar7/Scam-Detector/pull/25), [#29](https://github.com/raghavtalwar7/Scam-Detector/pull/29), [#31](https://github.com/raghavtalwar7/Scam-Detector/pull/31), [#44](https://github.com/raghavtalwar7/Scam-Detector/pull/44), [#60](https://github.com/raghavtalwar7/Scam-Detector/pull/60), [#61](https://github.com/raghavtalwar7/Scam-Detector/pull/61) |
| [5. Test](stages/05-test.md) | Built the cached eval runner and labelled dataset, calibrated the detector, and published the latest hybrid run. | [#32](https://github.com/raghavtalwar7/Scam-Detector/pull/32), [#33](https://github.com/raghavtalwar7/Scam-Detector/pull/33), [#35](https://github.com/raghavtalwar7/Scam-Detector/pull/35), [#41](https://github.com/raghavtalwar7/Scam-Detector/pull/41), [#63](https://github.com/raghavtalwar7/Scam-Detector/pull/63) |
| [6. Review](stages/06-review.md) | Fixed review findings on commit-specific approvals, lookalike domains, URL retention, and exact quotes. [Review findings and fixes](stages/06-review.md#findings-and-fixes). [Issue triage](stages/10-issue-triage.md). | [#23](https://github.com/raghavtalwar7/Scam-Detector/pull/23), [#25](https://github.com/raghavtalwar7/Scam-Detector/pull/25), [#35](https://github.com/raghavtalwar7/Scam-Detector/pull/35), [#42](https://github.com/raghavtalwar7/Scam-Detector/pull/42), [#55](https://github.com/raghavtalwar7/Scam-Detector/pull/55) |
| [7. Deploy](stages/07-deploy.md) | Configured free Render hosting and the Telegram webhook. Verified live web health and verdicts, a bot reply, and a guardian alert. | [#28](https://github.com/raghavtalwar7/Scam-Detector/pull/28), [#29](https://github.com/raghavtalwar7/Scam-Detector/pull/29), [#47](https://github.com/raghavtalwar7/Scam-Detector/pull/47), [#59](https://github.com/raghavtalwar7/Scam-Detector/pull/59) |
| [8. Automate](stages/08-automate.md) | Added CI and review-gated squash merges, weekly eval reports and recall alerts, and optional Codex regression triage. **Live status.** Codex triage is implemented in GitHub Actions and runs only when strict precision or recall drops on the same labelled sample. [Run #3](https://github.com/raghavtalwar7/Second-Look/actions/runs/47675435118) skipped triage because neither score dropped. Codex triage has yet to run live. This follow-up did not force a test run. | [#21](https://github.com/raghavtalwar7/Scam-Detector/pull/21), [#23](https://github.com/raghavtalwar7/Scam-Detector/pull/23), [#36](https://github.com/raghavtalwar7/Scam-Detector/pull/36), [#38](https://github.com/raghavtalwar7/Scam-Detector/pull/38), [#53](https://github.com/raghavtalwar7/Scam-Detector/pull/53) |

## Models and effort

Counts cover the task table in the evidence log, through [PR #67](https://github.com/raghavtalwar7/Second-Look/pull/67), including the original evidence-pack task. The audit table repeats historical entries and is excluded from the count. The low-effort experiment arm is documented in the comparison and has no separate task-log row.

| Model | Low | Medium | High | Unknown effort | Total |
| --- | ---: | ---: | ---: | ---: | ---: |
| GPT-6.2 Sol | 7 | 18 | 12 | 0 | 37 |
| Unknown | 0 | 0 | 0 | 23 | 23 |
| **Total** | **7** | **18** | **12** | **23** | **60** |

**23 log rows have model and effort recorded as `unknown` because those tasks ran without the header.** See the [missing-metadata audit](evidence-log.md#missing-metadata-audit) and [#57](https://github.com/raghavtalwar7/Scam-Detector/pull/57).

## Effort experiment

Both GPT-6.2 Sol runs started from the same commit and added rules-only detection for upfront fees tied to a prize, inheritance, or loan. The shared synthetic comparison combined both arms’ fixtures into 13 scams and seven legitimate controls. [Experiment comparison](stages/09-effort-experiment.md) · [High-effort run notes](experiments/effort-high.md)

| Measure | Low effort | High effort |
| --- | ---: | ---: |
| Elapsed time | 3 min 27 sec | 8 min 50 sec |
| Added detector or API cases | 8 | 20 |
| Strict scam recall on shared synthetic fixtures | 7/13 (53.85%) | 10/13 (76.92%) |
| Broad scam recall on shared synthetic fixtures | 8/13 (61.54%) | 11/13 (84.62%) |
| Legitimate controls flagged at either cutoff | 0/7 | 0/7 |
| Local Codex review findings | 3 P2, 1 P3 | 6 P2, 1 P3 |

High effort detected three more scams at each cutoff on the shared fixtures and took 5 min 23 sec longer. Both arms preserved all 460 original scores and verdicts. The high-effort arm merged after review fixes and 12 added regression cases. [Decision and review fixes, PR #56](https://github.com/raghavtalwar7/Scam-Detector/pull/56)

## Latest evaluation by source

The [latest hybrid report](../eval/reports/latest.md) covers 621 messages. The LLM contributed to 619 verdicts. Two synthetic India rows fell back to rules, one after an invalid response and one after a provider error. Strict counts `likely_scam`. Broad also counts `suspicious`. [Published report, PR #63](https://github.com/raghavtalwar7/Scam-Detector/pull/63)

| Source and detector path | Rows | Strict precision / recall / F1 | Broad precision / recall / F1 |
| --- | ---: | --- | --- |
| Public subtotal, LLM-assisted | 300 | 100.00% / 62.00% / 76.54% | 99.32% / 98.00% / 98.66% |
| `public:imc25-smishing` | 55 | 100.00% / 49.09% / 65.85% | 100.00% / 98.18% / 99.08% |
| `public:mendeley-sms-phishing` | 95 | 100.00% / 80.00% / 88.89% | 100.00% / 100.00% / 100.00% |
| `public:zenodo-nazario` | 75 | 100.00% / 66.67% / 80.00% | 100.00% / 97.33% / 98.65% |
| `public:zenodo-enron` (legitimate only) | 75 | 0.00% false-positive rate | 1.33% false-positive rate |
| `synthetic` (synthetic, LLM-assisted) | 170 | 100.00% / 87.74% / 93.47% | 94.64% / 100.00% / 97.25% |
| `synthetic-india` (synthetic, LLM-assisted) | 149 | 100.00% / 82.35% / 90.32% | 97.14% / 100.00% / 98.55% |
| `synthetic-india` (synthetic, rules-only fallback) | 2 | 100.00% / 50.00% / 66.67% | 100.00% / 100.00% / 100.00% |

## Limitations

- Public results describe the sampled datasets. Synthetic results measure coverage of generated scenarios. The report contains no user-feedback cohort.
- Broad warnings caught more scams in the public sample and also flagged one legitimate Enron message. The two fallback cases offer limited evidence about rules-only performance.
- The effort comparison covers one change and one pair of runs. Its timing, recall, and review findings describe that experiment.
