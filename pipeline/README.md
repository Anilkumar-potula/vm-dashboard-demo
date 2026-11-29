# Vulnerability management status synthesis: mock data and pipeline

This is the mocked data set and the deterministic pipeline behind the sample weekly report in my
Grab take-home write-up (Scenario 2: Status Synthesis). Running it rebuilds every figure in that
report from raw scanner exports.

**All data is synthetic.** Teams, repositories, hosts, URLs and AWS account IDs are invented.
CVE identifiers use the year 2099 (for example `CVE-2099-01011`), so none of them can be mistaken
for a real vulnerability. Nothing comes from an employer system.

## Quick start

Requires Python 3.9 or later and only the standard library.

```bash
python3 generate_mock_data.py mock_data      # optional: data is already included; seeded, so it rebuilds identically
python3 vm_pipeline.py mock_data out         # normalise, dedupe, own, prioritise, validate, compute metrics
python3 check_report.py out/weekly_tables_2026-11-27.md out/metrics_2026-11-27.json
python3 slack_notify.py out/metrics_2026-11-27.json mock_data/slack_channels.json   # dry run; add --send with SLACK_BOT_TOKEN to post
```

Expected output:

```
OK: 1339 open findings, 18 P0, 146 past SLA. Outputs in out/
OK: all 106 figures in the report are in the metrics file.
Dry run, payloads in out/slack/: 1 weekly org digest, 7 weekly team digests, 2 critical alerts, 6 escalations
```

## What is in the box

| Path | What it is |
|---|---|
| `mock_data/raw/` | One export per source, in that tool's own style: SonarQube issues, Dependabot alerts, Trivy results (secrets and image scans), Acunetix CSV, VAPT CSV, AWS Security Hub findings, SentinelOne CNAPP and EDR CSVs, plus an export manifest with record counts |
| `mock_data/backstage_catalog.json` | Groups (teams), components (repositories, with exposure and URL annotations), and resources (AWS accounts, endpoint groups). Seven components have no owner |
| `mock_data/cisa_kev_mock.json` | A mock KEV catalogue in the CISA feed format, including entries that match nothing in the estate |
| `mock_data/hardened_images_tracker.csv` | Each service's base image and Docker Hardened Images migration status |
| `mock_data/jira_security_tickets.csv` | Remediation tickets linked to findings, including five marked Done while the scanner still shows the finding open |
| `mock_data/scan_runs.csv` | Last successful scan per source or target, with expected cadence (two Acunetix targets are stale) |
| `mock_data/closed_findings_90d.csv` | Findings closed in the last 90 days, from the findings store, used for SLA compliance |
| `mock_data/snapshots/metrics_2026-11-20.json` | Last week's stored metrics, used for the week-on-week columns and team trend |
| `generate_mock_data.py` | Seeded generator that produced the files above |
| `vm_pipeline.py` | The pipeline |
| `mock_data/slack_channels.json` | Team-to-channel mapping, plus the leadership and security alerts channels |
| `slack_notify.py` | Builds the Slack messages (Block Kit JSON) from the metrics file; posts them only with `--send` |
| `check_report.py` | Blocks a generated report if it contains any figure that is not in the metrics file |
| `out/` | Pipeline outputs (regenerated on every run) |

## Pipeline steps

1. **Normalise.** One connector per source maps its export into a common schema: source, asset,
   identifier, CVSS or scanner severity, first seen, status.
2. **Deduplicate.** Container findings seen by both Trivy and CNAPP are merged on image digest and
   CVE. The CNAPP record is kept and marked `also_seen_in=Trivy` (41 rows become 19 findings).
3. **Assign owner.** Each asset is looked up in Backstage: repositories and images by component
   name, Acunetix targets by URL annotation, AWS findings by account ID, EDR by endpoint host.
   Anything without an owner goes to the Unowned queue rather than being dropped.
4. **Prioritise and set SLAs.** CISA KEV first, then CVSS, or the scanner's severity mapped to the
   CVSS bands when no score exists:

   | Priority | Rule | SLA |
   |---|---|---|
   | P0 | On KEV, or a verified exposed secret, or critical (CVSS 9.0+) on an internet-facing asset | 7 days; verified secrets 1 day |
   | P1 | Critical on an internal asset, or high (CVSS 7.0 to 8.9), or an unverified secret | 30 days |
   | P2 | Medium (CVSS 4.0 to 6.9) | 90 days |
   | P3 | Low or informational | 180 days |

   If a CVE is added to KEV after detection, its SLA restarts at seven days from the KEV date.
   Each finding carries a `reason`, for example "On CISA KEV since 12 Nov".
5. **Validate.** Totals per source must match the export manifest, and every finding must have an
   owner or sit in the Unowned queue; either failure blocks the run. Duplicates, stale scans and
   Jira conflicts are reported. Jira conflicts stay open until the scanner confirms the fix.
6. **Metrics.** Writes `metrics_<date>.json` (organisation, source and team figures, P0 items past
   SLA, data-quality notes), `weekly_tables_<date>.md`, `findings_normalised.csv` and
   `validation_report.json`.

## Slack automation

`slack_notify.py` turns the metrics file into four kinds of message:

| Message | When | Channel |
|---|---|---|
| Weekly team digest: open by priority, new this week, due in the next 7 days, past SLA, SLA compliance, hardened images, dashboard link | Monday 09:00 | Each team's security channel |
| Weekly programme summary: organisation totals against last week, teams getting worse | Monday 09:00 | `#sec-vm-leadership` |
| Critical alert: any P0 or critical-severity SentinelOne EDR or CNAPP finding raised in the last 24 hours | Each pipeline run | Owning team's channel; P0s also to `#security-alerts` |
| P0 escalation: days past SLA, asking for a fix date or an exception | With the weekly digest | Team channel and leadership |

Messages are built by template from the metrics file, so they always match the dashboards and
reports. They never carry secret values or exploit detail. Schedule it with cron or a CI job, for
example `0 9 * * 1` for the Monday digest and a daily run for alerts.

## Where AI fits

No language model runs in this code. In the real programme, Claude Code helped write these
connectors and calculations, and Claude skills write the weekly, monthly and quarterly narrative
from the metrics file only. `check_report.py` is the guard between the two: if a drafted report
contains a figure the metrics file does not, for example a rounded or estimated percentage, it is
blocked before review.

## Metric definitions

- **Open P0:** open findings with priority P0 after deduplication.
- **Closed within SLA (%):** findings closed in the trailing 90 days whose close date is on or
  before their SLA due date.
- **Past SLA:** open findings whose due date is before the as-of date.
- **Repositories with an owner:** Backstage components with a group owner.
- **Trend:** change in a team's past-SLA count against last week's snapshot.
