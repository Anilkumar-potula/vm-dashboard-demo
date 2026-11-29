#!/usr/bin/env python3
"""Vulnerability management status pipeline (mock version).

Steps, matching the Solution overview in the write-up:
  1. Normalise   one connector per scanner, into a common schema
  2. Deduplicate container findings seen by both Trivy and CNAPP
  3. Assign owner from the Backstage catalogue (or the Unowned queue)
  4. Prioritise  CISA KEV first, then CVSS or mapped severity; set SLA due dates
  5. Validate    reconcile totals, ownership, stale scans, Jira conflicts
  6. Metrics     write the metrics file that the report skills read

No language model is used anywhere in this file. Standard library only.

Usage:  python3 vm_pipeline.py [data_dir] [out_dir] [as_of YYYY-MM-DD]
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

DATA = Path(sys.argv[1] if len(sys.argv) > 1 else "mock_data")
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "out")
AS_OF = date.fromisoformat(sys.argv[3]) if len(sys.argv) > 3 else date(2026, 11, 27)

SLA_DAYS = {"P0": 7, "P1": 30, "P2": 90, "P3": 180}
SECRET_SLA_DAYS = 1
SOURCES = ["Dependabot", "SonarQube", "SentinelOne CNAPP", "AWS CSPM", "Acunetix",
           "Trivy", "VAPT", "SentinelOne EDR"]
# Scanner severity -> CVSS band, used only when a finding has no CVSS score
SEVERITY_MAP = {
    "BLOCKER": "critical", "CRITICAL": "critical", "HIGH": "high", "MAJOR": "medium",
    "MEDIUM": "medium", "MINOR": "low", "LOW": "low", "INFO": "low", "INFORMATIONAL": "low",
    "Critical": "critical", "High": "high", "Medium": "medium", "Low": "low",
    "Informational": "low",
}
SONAR_MAP = {"BLOCKER": "critical", "CRITICAL": "high", "MAJOR": "medium",
             "MINOR": "low", "INFO": "low"}


def d(s):
    return date.fromisoformat(s[:10])


def load_json(p):
    return json.loads(Path(p).read_text())


def load_csv(p):
    with Path(p).open() as f:
        return list(csv.DictReader(f))


def pct(w, n):
    return int(100 * w / n + 0.5) if n else None


# ------------------------------------------------------------------ 1. normalise
def finding(source, native_id, asset_kind, asset, identifier, title, first_seen,
            cvss=None, severity=None, **extra):
    f = dict(finding_id=f"{source}:{native_id}", source=source, native_id=native_id,
             asset_kind=asset_kind, asset=asset, identifier=identifier, title=title,
             cvss=cvss, severity=severity, first_seen=first_seen, status="open",
             image_digest="", verified_secret=False, also_seen_in="")
    f.update(extra)
    return f


def normalise(raw):
    out = []
    for i in load_json(raw / "sonarqube_issues.json")["issues"]:
        out.append(finding("SonarQube", i["key"], "repo", i["project"], i["rule"],
                           i["message"], d(i["creationDate"]), severity=SONAR_MAP[i["severity"]]))
    for a in load_json(raw / "dependabot_alerts.json"):
        adv = a["security_advisory"]
        out.append(finding("Dependabot", f'{a["repository"]["name"]}#{a["number"]}', "repo",
                           a["repository"]["name"], adv["cve_id"], adv["summary"],
                           d(a["created_at"]), cvss=adv["cvss"]["score"], url=a["html_url"]))
    for art in load_json(raw / "trivy_results.json"):
        for res in art["Results"]:
            if res["Class"] == "secret":
                for s in res["Secrets"]:
                    out.append(finding("Trivy", s["x_finding_id"], "repo",
                                       art["ArtifactName"].split("/")[-1], s["RuleID"],
                                       f'{s["Title"]} in {res["Target"]}', d(s["x_first_seen"]),
                                       severity=SEVERITY_MAP[s["Severity"]], kind="secret",
                                       verified_secret=bool(s["x_verified"])))
            else:
                digest = art["Metadata"]["RepoDigests"][0].split("@")[1]
                for v in res["Vulnerabilities"]:
                    out.append(finding("Trivy", v["x_finding_id"], "image",
                                       art["ArtifactName"].split("/")[-1], v["VulnerabilityID"],
                                       f'{v["PkgName"]} vulnerability', d(v["x_first_seen"]),
                                       cvss=v["CVSS"]["nvd"]["V3Score"], image_digest=digest))
    for r in load_csv(raw / "acunetix_vulnerabilities.csv"):
        out.append(finding("Acunetix", r["Vulnerability ID"], "url", r["Target URL"], r["Name"],
                           r["Name"], d(r["First Seen"]), severity=SEVERITY_MAP[r["Severity"]]))
    for r in load_csv(raw / "vapt_findings.csv"):
        out.append(finding("VAPT", r["finding_id"], "repo", r["asset"], r["finding_id"],
                           r["title"], d(r["reported_on"]),
                           cvss=float(r["cvss"]) if r["cvss"] else None,
                           severity=SEVERITY_MAP[r["severity"]], engagement=r["engagement"]))
    for h in load_json(raw / "aws_securityhub_findings.json")["Findings"]:
        out.append(finding("AWS CSPM", h["Id"].split("/")[-1], "aws_account", h["AwsAccountId"],
                           h["Title"], h["Title"], d(h["FirstObservedAt"]),
                           severity=SEVERITY_MAP[h["Severity"]["Label"]]))
    for r in load_csv(raw / "sentinelone_cnapp_findings.csv"):
        out.append(finding("SentinelOne CNAPP", r["finding_id"], "image", r["image"].split("/")[-1],
                           r["cve"], f'{r["cve"]} in {r["workload"]}', d(r["first_detected"]),
                           cvss=float(r["cvss"]), image_digest=r["image_digest"]))
    for r in load_csv(raw / "sentinelone_edr_vulnerabilities.csv"):
        out.append(finding("SentinelOne EDR", r["id"], "endpoint", r["endpoint"], r["cve"],
                           f'{r["application"]} {r["cve"]}', d(r["first_detected"]),
                           cvss=float(r["cvss"])))
    return out


# ------------------------------------------------------------------ 2. deduplicate
def deduplicate(findings):
    """Merge container findings on (image digest, CVE). CNAPP record wins."""
    groups = defaultdict(list)
    for f in findings:
        if f["image_digest"]:
            groups[(f["image_digest"], f["identifier"])].append(f)
    drop, rows_in_dupes, merged = set(), 0, 0
    for g in groups.values():
        if len(g) < 2:
            continue
        rows_in_dupes += len(g)
        merged += 1
        g.sort(key=lambda f: (f["source"] != "SentinelOne CNAPP", f["first_seen"]))
        keep = g[0]
        keep["also_seen_in"] = ",".join(sorted({x["source"] for x in g[1:]}))
        keep["first_seen"] = min(x["first_seen"] for x in g)
        drop.update(x["finding_id"] for x in g[1:])
    return [f for f in findings if f["finding_id"] not in drop], rows_in_dupes, merged


# ------------------------------------------------------------------ 3. ownership
def build_catalogue(path):
    items = load_json(path)["items"]
    titles = {g["metadata"]["name"]: g["metadata"]["title"] for g in items if g["kind"] == "Group"}
    lookup, repos = {}, {}
    for it in items:
        if it["kind"] == "Group":
            continue
        ann = it["metadata"].get("annotations", {})
        owner_ref = it["spec"].get("owner", "")
        owner = titles.get(owner_ref.replace("group:", "")) if owner_ref else None
        entry = {"owner": owner, "internet": ann.get("example.com/exposure") == "internet",
                 "name": it["metadata"]["name"]}
        if it["kind"] == "Component":
            lookup[("repo", it["metadata"]["name"])] = entry
            lookup[("image", it["metadata"]["name"])] = entry
            if ann.get("example.com/url"):
                lookup[("url", ann["example.com/url"])] = entry
            repos[it["metadata"]["name"]] = owner
        elif it["spec"]["type"] == "aws-account":
            lookup[("aws_account", ann["aws.amazon.com/account-id"])] = entry
        elif it["spec"]["type"] == "endpoint-group":
            for h in ann["example.com/hosts"].split(","):
                lookup[("endpoint", h)] = entry
    return lookup, repos, list(titles.values())


def assign_owner(findings, lookup):
    for f in findings:
        e = lookup.get((f["asset_kind"], f["asset"]))
        f["team"] = e["owner"] if e and e["owner"] else "Unowned"
        f["internet_facing"] = bool(e and e["internet"])
        f["catalogue_entity"] = e["name"] if e else ""


# ------------------------------------------------------------------ 4. prioritise
def band(f):
    if f["cvss"] is not None:
        c = f["cvss"]
        return "critical" if c >= 9 else "high" if c >= 7 else "medium" if c >= 4 else "low"
    return f["severity"]


def prioritise(findings, kev):
    for f in findings:
        kev_date = kev.get(f["identifier"])
        b = band(f)
        start, sla = f["first_seen"], None
        if kev_date:
            prio, reason = "P0", f"On CISA KEV since {kev_date:%-d %b}"
            start = max(f["first_seen"], kev_date)           # SLA restarts at KEV date
        elif f.get("kind") == "secret":
            if f["verified_secret"]:
                prio, reason, sla = "P0", "Verified exposed secret", SECRET_SLA_DAYS
            else:
                prio, reason = "P1", "Unverified secret, pending verification"
        elif b == "critical" and f["internet_facing"]:
            prio, reason = "P0", "Critical severity on an internet-facing asset"
        elif b in ("critical", "high"):
            prio = "P1"
            reason = "Critical severity on an internal asset" if b == "critical" else "High severity"
        elif b == "medium":
            prio, reason = "P2", "Medium severity"
        else:
            prio, reason = "P3", "Low or informational severity"
        if f["cvss"] is None and f.get("kind") != "secret":
            reason += " (mapped from scanner severity)"
        sla = sla or SLA_DAYS[prio]
        f.update(priority=prio, reason=reason, sla_start=start,
                 sla_due=start + timedelta(days=sla))
        f["past_sla"] = AS_OF > f["sla_due"]
        f["days_past_sla"] = (AS_OF - f["sla_due"]).days if f["past_sla"] else 0


# ------------------------------------------------------------------ 5. validate
def validate(raw_findings, findings, manifest, repos, scan_runs, jira, dupes):
    checks, blocking = [], False
    parsed = Counter(f["source"] for f in raw_findings)
    mismatches = {s: {"export": n, "parsed": parsed.get(s, 0)}
                  for s, n in manifest["record_counts"].items() if parsed.get(s, 0) != n}
    checks.append({"check": "Totals per source match the latest export",
                   "passed": not mismatches, "blocking": True, "detail": mismatches or "all match"})
    blocking |= bool(mismatches)

    rows, merged = dupes
    checks.append({"check": "Duplicates merged on image digest and CVE", "passed": True,
                   "blocking": False,
                   "detail": {"duplicate_rows": rows, "merged_into": merged,
                              "sources": "Trivy and SentinelOne CNAPP"}})

    unowned_repos = sorted(r for r, o in repos.items() if not o)
    unowned = [f for f in findings if f["team"] == "Unowned"]
    no_owner_field = [f for f in findings if not f.get("team")]
    checks.append({"check": "Every finding has an owner or is in the Unowned queue",
                   "passed": not no_owner_field, "blocking": True,
                   "detail": {"repos_without_owner": len(unowned_repos),
                              "unowned_repo_names": unowned_repos,
                              "findings_in_unowned_queue": len(unowned)}})
    blocking |= bool(no_owner_field)

    stale = []
    for s in scan_runs:
        age = (AS_OF - d(s["last_successful_scan"])).days
        if age > int(s["expected_cadence_days"]):
            stale.append({"source": s["source"], "target": s["target"], "age_days": age})
    # VAPT runs per engagement, so a 180-day cadence is expected, not stale
    checks.append({"check": "Scans older than their expected cadence are flagged",
                   "passed": True, "blocking": False,
                   "detail": {"stale_targets": stale, "count": len(stale)}})

    open_ids = {f["finding_id"].replace("Dependabot:", "dependabot:")
                .replace("SonarQube:", "sonarqube:").replace("Trivy:", "trivy:")
                .replace("Acunetix:", "acunetix:").replace("VAPT:", "vapt:")
                .replace("AWS CSPM:", "securityhub:").replace("SentinelOne CNAPP:", "cnapp:")
                .replace("SentinelOne EDR:", "edr:") for f in findings}
    conflicts = [j for j in jira if j["status"] == "Done" and j["finding_fingerprint"] in open_ids]
    checks.append({"check": "Jira status agrees with scanner status",
                   "passed": True, "blocking": False,
                   "detail": {"done_in_jira_but_open_in_scanner": len(conflicts),
                              "tickets": [c["key"] for c in conflicts],
                              "action": "kept open; listed for verification"}})
    return checks, blocking, {"unowned_repos": unowned_repos, "stale": stale,
                              "conflicts": conflicts}


# ------------------------------------------------------------------ 6. metrics
def metrics(findings, closed, tracker, repos, teams, snapshot, dq):
    by_team = defaultdict(list)
    for f in findings:
        by_team[f["team"]].append(f)

    def sla_pct(rows, prio):
        r = [c for c in rows if c["priority"] == prio]
        w = sum(1 for c in r if d(c["closed_at"]) <= d(c["sla_due"]))
        return pct(w, len(r)), len(r), w

    closed_by_team = defaultdict(list)
    for c in closed:
        if AS_OF - timedelta(days=90) < d(c["closed_at"]) <= AS_OF:
            closed_by_team[c["team"]].append(c)
    all_closed = [c for rows in closed_by_team.values() for c in rows]

    svc = defaultdict(lambda: [0, 0])
    for s in tracker:
        svc[s["team"]][1] += 1
        svc[s["team"]][0] += s["on_hardened_image"] == "yes"
    owned_repos = sum(1 for o in repos.values() if o)

    org = {
        "open_findings": len(findings),
        "open_p0": sum(f["priority"] == "P0" for f in findings),
        "open_p1": sum(f["priority"] == "P1" for f in findings),
        "p0_closed_within_sla_pct": sla_pct(all_closed, "P0")[0],
        "p1_closed_within_sla_pct": sla_pct(all_closed, "P1")[0],
        "past_sla": sum(f["past_sla"] for f in findings),
        "p0_past_sla": sum(f["past_sla"] and f["priority"] == "P0" for f in findings),
        "repos_with_owner_pct": pct(owned_repos, len(repos)),
        "repos_with_owner": {"owned": owned_repos, "total": len(repos)},
        "hardened_images": {"migrated": sum(v[0] for v in svc.values()),
                            "total": sum(v[1] for v in svc.values()),
                            "pct": pct(sum(v[0] for v in svc.values()),
                                       sum(v[1] for v in svc.values()))},
        "new_7d": sum((AS_OF - f["first_seen"]).days < 7 for f in findings),
        "closed_sample_90d": {"p0": sla_pct(all_closed, "P0")[1], "p1": sla_pct(all_closed, "P1")[1]},
    }
    by_source = {}
    for s in SOURCES:
        r = [f for f in findings if f["source"] == s]
        by_source[s] = {"open": len(r), "p0": sum(f["priority"] == "P0" for f in r),
                        "p1": sum(f["priority"] == "P1" for f in r),
                        "past_sla": sum(f["past_sla"] for f in r)}
    team_rows = {}
    for t in teams + ["Unowned"]:
        r = by_team.get(t, [])
        past = sum(f["past_sla"] for f in r)
        last = snapshot["teams"].get(t, {}).get("past_sla")
        trend = None if last is None else "Worse" if past > last else "Better" if past < last else "Same"
        p0s, p1s = sla_pct(closed_by_team.get(t, []), "P0"), sla_pct(closed_by_team.get(t, []), "P1")
        new = [f for f in r if (AS_OF - f["first_seen"]).days < 7]
        team_rows[t] = {"open": len(r), "open_p0": sum(f["priority"] == "P0" for f in r),
                        "open_p1": sum(f["priority"] == "P1" for f in r),
                        "new_7d": len(new), "new_p0_7d": sum(f["priority"] == "P0" for f in new),
                        "due_next_7d": sum(not f["past_sla"] and (f["sla_due"] - AS_OF).days <= 7 for f in r),
                        "p0_past_sla": sum(f["past_sla"] and f["priority"] == "P0" for f in r),
                        "p0_closed_within_sla_pct": p0s[0], "p1_closed_within_sla_pct": p1s[0],
                        "past_sla": past, "hardened_images": {"migrated": svc[t][0], "total": svc[t][1]}
                        if t in svc else None,
                        "past_sla_last_week": last, "trend": trend}
    p0_overdue = sorted(
        [{"team": f["team"], "source": f["source"], "asset": f["asset"], "identifier": f["identifier"],
          "reason": f["reason"], "sla_due": f["sla_due"].isoformat(), "days_past_sla": f["days_past_sla"]}
         for f in findings if f["priority"] == "P0" and f["past_sla"]],
        key=lambda x: -x["days_past_sla"])
    alerts = [
        {"finding_id": f["finding_id"], "team": f["team"], "source": f["source"], "priority": f["priority"],
         "asset": f["asset"], "identifier": f["identifier"], "cvss": f["cvss"], "reason": f["reason"],
         "triggered_on": f["sla_start"].isoformat(), "sla_due": f["sla_due"].isoformat()}
        for f in findings
        if f["source"] in ("SentinelOne EDR", "SentinelOne CNAPP")
        and (f["priority"] == "P0" or band(f) == "critical")
        and (AS_OF - f["sla_start"]).days < 1]
    return {
        "as_of": AS_OF.isoformat(),
        "critical_alerts_24h": alerts,
        "definitions": {
            "open_p0": "open findings with priority P0 after deduplication",
            "closed_within_sla_pct": "findings closed in the trailing 90 days whose close date is on or before the SLA due date",
            "past_sla": "open findings whose SLA due date is before the as-of date",
            "repos_with_owner_pct": "Backstage components with a group owner",
            "trend": "change in a team's past-SLA count against last week's snapshot",
        },
        "org": org, "org_last_week": snapshot["org"], "by_source": by_source, "teams": team_rows,
        "p0_past_sla": p0_overdue,
        "data_quality": {
            "unowned_repos": len(dq["unowned_repos"]),
            "unowned_findings": len(by_team.get("Unowned", [])),
            "stale_scans": dq["stale"],
            "jira_conflicts": len(dq["conflicts"]),
        },
    }


# ------------------------------------------------------------------ report tables
def tables_md(m):
    o, lw = m["org"], m["org_last_week"]
    L = [f"# Weekly vulnerability metrics, as of {m['as_of']}", "",
         "Generated by vm_pipeline.py. The report skill reads these figures; it does not compute them.", "",
         "## Organisation summary", "", "| Measure | This week | Last week |", "|---|---|---|",
         f"| Open P0 findings | {o['open_p0']} | {lw['open_p0']} |",
         f"| P0 closed within SLA | {o['p0_closed_within_sla_pct']}% | {lw['p0_closed_within_sla_pct']}% |",
         f"| P1 closed within SLA | {o['p1_closed_within_sla_pct']}% | {lw['p1_closed_within_sla_pct']}% |",
         f"| Findings past SLA (all priorities) | {o['past_sla']} | {lw['past_sla']} |",
         f"| Repositories with an owner in Backstage | {o['repos_with_owner_pct']}% | {lw['repos_with_owner_pct']}% |",
         f"| Services on Docker Hardened Images | {o['hardened_images']['migrated']} of {o['hardened_images']['total']} "
         f"({o['hardened_images']['pct']}%) | {lw['hardened_images']['migrated']} of {lw['hardened_images']['total']} |",
         "", "## Open findings by source", "", "| Source | Open | P0 | P1 | Past SLA |", "|---|---|---|---|---|"]
    for s, r in sorted(m["by_source"].items(), key=lambda x: -x[1]["open"]):
        L.append(f"| {s} | {r['open']} | {r['p0']} | {r['p1']} | {r['past_sla']} |")
    L.append(f"| **Total** | {o['open_findings']} | {o['open_p0']} | {o['open_p1']} | {o['past_sla']} |")
    L += ["", "## Team SLA view", "",
          "| Team | Open P0 | P0 within SLA | P1 within SLA | Past SLA | Hardened images | Trend |",
          "|---|---|---|---|---|---|---|"]
    for t, r in m["teams"].items():
        if t == "Unowned":
            continue
        h = r["hardened_images"]
        L.append(f"| {t} | {r['open_p0']} | {r['p0_closed_within_sla_pct']}% | "
                 f"{r['p1_closed_within_sla_pct']}% | {r['past_sla']} | {h['migrated']} of {h['total']} | {r['trend']} |")
    u = m["teams"]["Unowned"]
    L += ["", f"Unowned queue: {u['open']} open findings, {u['open_p0']} P0, {u['past_sla']} past SLA.", "",
          "## P0 findings past SLA", "", "| Team | Source | Asset | Reason | Due | Days past SLA |",
          "|---|---|---|---|---|---|"]
    for r in m["p0_past_sla"]:
        L.append(f"| {r['team']} | {r['source']} | {r['asset']} | {r['reason']} | {r['sla_due']} | {r['days_past_sla']} |")
    dq = m["data_quality"]
    L += ["", "## Data quality notes", ""]
    dd = m["_dupes"]
    L.append(f"- {dd['duplicate_rows']} duplicate findings across Trivy and CNAPP were merged into {dd['merged_into']} unique items.")
    L.append(f"- {dq['unowned_repos']} repositories have no Backstage owner; their {dq['unowned_findings']} findings sit in the Unowned queue.")
    acx = [s for s in dq["stale_scans"] if s["source"] == "Acunetix"]
    L.append(f"- Acunetix results for {len(acx)} applications are more than 14 days old.")
    L.append(f"- {dq['jira_conflicts']} findings show Done in Jira but are still open in the latest scan; marked for verification.")
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ main
def main():
    raw_findings = normalise(DATA / "raw")
    raw_copy = [dict(f) for f in raw_findings]
    findings, rows_in_dupes, merged = deduplicate(raw_findings)
    lookup, repos, teams = build_catalogue(DATA / "backstage_catalog.json")
    assign_owner(findings, lookup)
    kev = {v["cveID"]: d(v["dateAdded"]) for v in load_json(DATA / "cisa_kev_mock.json")["vulnerabilities"]}
    prioritise(findings, kev)
    checks, blocking, dq = validate(raw_copy, findings, load_json(DATA / "raw" / "export_manifest.json"),
                                    repos, load_csv(DATA / "scan_runs.csv"),
                                    load_csv(DATA / "jira_security_tickets.csv"), (rows_in_dupes, merged))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "validation_report.json").write_text(json.dumps(checks, indent=2, default=str) + "\n")
    if blocking:
        print("BLOCKED: a blocking validation check failed; see validation_report.json")
        sys.exit(1)

    snapshot = load_json(DATA / "snapshots" / f"metrics_{(AS_OF - timedelta(days=7)).isoformat()}.json")
    m = metrics(findings, load_csv(DATA / "closed_findings_90d.csv"),
                load_csv(DATA / "hardened_images_tracker.csv"), repos, teams, snapshot, dq)
    m["_dupes"] = {"duplicate_rows": rows_in_dupes, "merged_into": merged}
    m["validation"] = [{"check": c["check"], "passed": c["passed"]} for c in checks]
    (OUT / f"metrics_{AS_OF.isoformat()}.json").write_text(json.dumps(m, indent=2, default=str) + "\n")
    (OUT / f"weekly_tables_{AS_OF.isoformat()}.md").write_text(tables_md(m))

    fields = ["finding_id", "source", "team", "priority", "reason", "asset_kind", "asset",
              "internet_facing", "identifier", "title", "cvss", "severity", "first_seen",
              "sla_start", "sla_due", "past_sla", "days_past_sla", "also_seen_in"]
    with (OUT / "findings_normalised.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(sorted(findings, key=lambda f: (f["priority"], f["team"], f["finding_id"])))
    print(f"OK: {len(findings)} open findings, {m['org']['open_p0']} P0, "
          f"{m['org']['past_sla']} past SLA. Outputs in {OUT}/")


if __name__ == "__main__":
    main()
