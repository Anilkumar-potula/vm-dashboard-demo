# Vulnerability Management Dashboard (mock)

A working mock of a team-level vulnerability management dashboard, built for a Technical Program Manager take-home assessment.

**Live demo:** open `index.html`, or the GitHub Pages link for this repository.

> All data is invented. Teams, assets, AWS account IDs and CVE identifiers (year 2099) are synthetic. Nothing comes from a real organisation.

## What it shows

- Headline figures: total open issues, Critical (P0), High (P1), and out of SLA, each with the change on last week
- Donut charts by priority, by source (SonarQube, Dependabot, Trivy, Acunetix, VAPT, AWS CSPM, SentinelOne CNAPP and EDR) and out-of-SLA by priority
- Area charts: weekly burndown, and open issues by priority over 12 weeks
- The five issues to prioritise, with a full issues page filtered by team, priority, source, SLA status and search
- Exports: issues and team summary (CSV), weekly report (Markdown and printable HTML) and a Slack digest

The team filter at the top switches every widget from the organisation view to one team.

![Filtering by team](media/dashboard-team-filter.gif)
![Finding the issues to fix](media/dashboard-issues-page.gif)
![Reading the trends](media/dashboard-trends.gif)

## Prioritisation and SLAs

| Priority | Rule | SLA |
|---|---|---|
| P0 Critical | On CISA KEV, a verified exposed secret, or CVSS 9.0+ on an internet-facing asset | 7 days (secrets 24 hours) |
| P1 High | CVSS 9.0+ on an internal asset, CVSS 7.0 to 8.9, or an unverified secret | 30 days |
| P2 Medium | CVSS 4.0 to 6.9 | 90 days |
| P3 Low | CVSS below 4.0 | 180 days |

## The pipeline behind the numbers

`pipeline/` holds the deterministic pipeline that produces the figures: scanner exports are normalised, deduplicated, assigned an owner from Backstage, prioritised by KEV and CVSS, validated, and turned into metrics, Slack messages and report tables. See `pipeline/README.md`.

```bash
cd pipeline
python3 vm_pipeline.py mock_data out
python3 check_report.py out/weekly_tables_2026-11-27.md out/metrics_2026-11-27.json
python3 slack_notify.py out/metrics_2026-11-27.json mock_data/slack_channels.json
```
