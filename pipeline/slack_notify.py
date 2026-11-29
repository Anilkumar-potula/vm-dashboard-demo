#!/usr/bin/env python3
"""Build the Slack messages for the weekly routine and the critical alerts.

Reads the metrics file written by vm_pipeline.py, so every number in a message
comes from the same validated figures as the dashboards and reports. No
language model is used.

Messages:
  * Weekly team digest (Monday 09:00) to each team's channel: open findings,
    new this week, due in the next 7 days, past SLA, SLA compliance, and a
    link to the team's filtered dashboard.
  * Weekly organisation digest to the programme leadership channel.
  * Critical alerts: any P0 or critical-severity SentinelOne EDR or CNAPP
    finding raised in the last 24 hours goes to the owning team's channel,
    with P0s copied to the security alerts channel.
  * Escalations: P0 findings past SLA go to the team channel and leadership.

Default is a dry run that writes Block Kit payloads to out/slack/. With --send
and a SLACK_BOT_TOKEN in the environment it posts them with chat.postMessage.

Usage:  python3 slack_notify.py out/metrics_2026-11-27.json mock_data/slack_channels.json [--send]
"""
import json
import os
import sys
import urllib.request
from pathlib import Path

DASHBOARD = "https://vm-dashboards.example.com/team/{slug}"


def section(text):
    return {"type": "section", "text": {"type": "mrkdwn", "text": text}}


def fields(pairs):
    return {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{v}"} for k, v in pairs]}


def team_digest(team, r, m, cfg):
    h = r["hardened_images"]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": f"Weekly security health check: {team}"}},
        section(f"Week ending {m['as_of']}. Figures from the validated metrics file."),
        fields([("Open findings", f"{r['open']} ({r['open_p0']} P0, {r['open_p1']} P1)"),
                ("New this week", f"{r['new_7d']} ({r['new_p0_7d']} P0)"),
                ("Due in the next 7 days", str(r["due_next_7d"])),
                ("Past SLA", f"{r['past_sla']} ({r['p0_past_sla']} P0)"),
                ("P0 / P1 closed within SLA", f"{r['p0_closed_within_sla_pct']}% / {r['p1_closed_within_sla_pct']}%"),
                ("Hardened images", f"{h['migrated']} of {h['total']} services")]),
    ]
    if r["p0_past_sla"]:
        blocks.append(section(f":rotating_light: {r['p0_past_sla']} P0 findings are past SLA. "
                              "See the escalation thread."))
    blocks.append(section(f"<{DASHBOARD.format(slug=cfg['teams'][team]['slug'])}|Open your team dashboard>"))
    return {"channel": cfg["teams"][team]["channel"], "text": f"Weekly security health check: {team}",
            "blocks": blocks}


def org_digest(m, cfg):
    o, lw = m["org"], m["org_last_week"]
    worse = [t for t, r in m["teams"].items() if r.get("trend") == "Worse"]
    blocks = [
        {"type": "header", "text": {"type": "plain_text", "text": "Vulnerability management: weekly summary"}},
        section(f"Week ending {m['as_of']}."),
        fields([("Open P0", f"{o['open_p0']} (last week {lw['open_p0']})"),
                ("New findings this week", str(o["new_7d"])),
                ("Past SLA", f"{o['past_sla']} (last week {lw['past_sla']})"),
                ("P0 closed within SLA", f"{o['p0_closed_within_sla_pct']}% (last week {lw['p0_closed_within_sla_pct']}%)"),
                ("P1 closed within SLA", f"{o['p1_closed_within_sla_pct']}% (last week {lw['p1_closed_within_sla_pct']}%)"),
                ("Hardened images", f"{o['hardened_images']['migrated']} of {o['hardened_images']['total']}")]),
        section("Teams with a rising past-SLA count: " + (", ".join(worse) if worse else "none")),
    ]
    return {"channel": cfg["leadership_channel"], "text": "Vulnerability management: weekly summary",
            "blocks": blocks}


def critical_alert(a, cfg):
    text = (f":red_circle: *{a['priority']} {a['source']} finding* for *{a['team']}*\n"
            f"`{a['identifier']}` on `{a['asset']}`, CVSS {a['cvss']}\n"
            f"Why: {a['reason']}. Fix by *{a['sla_due']}*.")
    out = [{"channel": cfg["teams"][a["team"]]["channel"], "text": text, "blocks": [section(text)]}]
    if a["priority"] == "P0":
        out.append({"channel": cfg["security_alerts_channel"], "text": text, "blocks": [section(text)]})
    return out


def escalation(r, cfg):
    text = (f":rotating_light: *P0 past SLA* in *{r['team']}*: `{r['identifier']}` on `{r['asset']}`. "
            f"{r['reason']}. Due {r['sla_due']}, now {r['days_past_sla']} days past SLA. "
            "Owner to reply with a fix date or an exception request.")
    return [{"channel": cfg["teams"][r["team"]]["channel"], "text": text, "blocks": [section(text)]},
            {"channel": cfg["leadership_channel"], "text": text, "blocks": [section(text)]}]


def post(msg, token):
    req = urllib.request.Request("https://slack.com/api/chat.postMessage",
                                 data=json.dumps(msg).encode(),
                                 headers={"Authorization": f"Bearer {token}",
                                          "Content-Type": "application/json; charset=utf-8"})
    with urllib.request.urlopen(req) as resp:
        body = json.loads(resp.read())
    if not body.get("ok"):
        raise SystemExit(f"Slack error for {msg['channel']}: {body.get('error')}")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    m = json.loads(Path(sys.argv[1]).read_text())
    cfg = json.loads(Path(sys.argv[2]).read_text())
    msgs = {"weekly_org_digest": [org_digest(m, cfg)],
            "weekly_team_digests": [team_digest(t, r, m, cfg) for t, r in m["teams"].items() if t in cfg["teams"]],
            "critical_alerts": [x for a in m["critical_alerts_24h"] for x in critical_alert(a, cfg)],
            "escalations": [x for r in m["p0_past_sla"] for x in escalation(r, cfg)]}
    out = Path(sys.argv[1]).parent / "slack"
    out.mkdir(exist_ok=True)
    for name, items in msgs.items():
        (out / f"{name}.json").write_text(json.dumps(items, indent=2) + "\n")
    summary = ", ".join(f"{len(v)} {k.replace('_', ' ')}" for k, v in msgs.items())
    if "--send" in sys.argv:
        token = os.environ.get("SLACK_BOT_TOKEN")
        if not token:
            sys.exit("Set SLACK_BOT_TOKEN to send.")
        for items in msgs.values():
            for msg in items:
                post(msg, token)
        print(f"Sent: {summary}")
    else:
        print(f"Dry run, payloads in {out}/: {summary}")


if __name__ == "__main__":
    main()
