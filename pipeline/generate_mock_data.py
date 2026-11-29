#!/usr/bin/env python3
"""Generate the mocked data set behind the weekly status report.

Everything here is synthetic. Team names, repositories, hosts, AWS account IDs
and CVE identifiers are invented. CVE IDs use the year 2099 so they can never
be mistaken for real vulnerabilities.

The generator is seeded, so it produces the same files on every run. It works
backwards from the figures in the sample weekly report (week ending
27 November 2026) and writes raw exports in each scanner's own style. The
pipeline (vm_pipeline.py) then rebuilds those figures from the raw files
without knowing the targets.

Usage:  python3 generate_mock_data.py [output_dir]
"""
import csv
import json
import random
import sys
from datetime import date, timedelta
from pathlib import Path

SEED = 20261127
AS_OF = date(2026, 11, 27)
rng = random.Random(SEED)
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "mock_data")

# ---------------------------------------------------------------- targets
TEAMS = ["Payments", "Listings", "Search and Discovery", "Mobile",
         "Agent Tools", "Data Platform", "Infra Platform"]
SLUG = {"Payments": "pay", "Listings": "lst", "Search and Discovery": "srch",
        "Mobile": "mob", "Agent Tools": "agt", "Data Platform": "data",
        "Infra Platform": "infra"}

# team: open P0, past SLA, open findings (chosen), services, on hardened images
TEAM_T = {
    "Payments":             dict(p0=5, past=38, open=260, svc=14, dhi=4),
    "Listings":             dict(p0=4, past=31, open=290, svc=22, dhi=9),
    "Search and Discovery": dict(p0=3, past=22, open=215, svc=18, dhi=8),
    "Mobile":               dict(p0=2, past=19, open=150, svc=10, dhi=3),
    "Agent Tools":          dict(p0=2, past=14, open=140, svc=16, dhi=7),
    "Data Platform":        dict(p0=1, past=12, open=130, svc=20, dhi=6),
    "Infra Platform":       dict(p0=1, past=10, open=131, svc=20, dhi=9),
}
# P0 / P1 closed within SLA over the trailing 90 days (percent, per team)
TEAM_SLA = {
    "Payments": (61, 66), "Listings": (80, 72), "Search and Discovery": (88, 79),
    "Mobile": (85, 70), "Agent Tools": (90, 81), "Data Platform": (92, 77),
    "Infra Platform": (95, 84),
}
ORG_SLA = (82, 74)

# source: open, P0, P1, past SLA   (after deduplication)
SRC_T = {
    "Dependabot":        (612, 7, 118, 64),
    "SonarQube":         (284, 2, 41, 22),
    "SentinelOne CNAPP": (197, 3, 36, 19),
    "AWS CSPM":          (163, 2, 29, 17),
    "Acunetix":          (38, 1, 9, 8),
    "Trivy":             (9, 2, 7, 3),
    "VAPT":              (14, 1, 5, 6),
    "SentinelOne EDR":   (22, 0, 6, 7),
}
UNOWNED_SRC = {"Dependabot": 12, "SonarQube": 8, "Acunetix": 3}   # 23 findings
PAST_P0_FIXED = {("Payments", "Dependabot"): 3}                    # KEV, past SLA

SLA_DAYS = {"P0": 7, "P1": 30, "P2": 90, "P3": 180}

# ---------------------------------------------------------------- helpers
def iso(d):
    return d.isoformat()

def fill(rows, cols):
    """Random integer matrix with the given row and column sums."""
    rows, cols = dict(rows), dict(cols)
    assert sum(rows.values()) == sum(cols.values()), (rows, cols)
    m = {(r, c): 0 for r in rows for c in cols}
    for _ in range(sum(rows.values())):
        cells = [(r, c) for r in rows for c in cols if rows[r] and cols[c]]
        weights = [rows[r] * cols[c] for r, c in cells]
        r, c = rng.choices(cells, weights)[0]
        m[(r, c)] += 1
        rows[r] -= 1
        cols[c] -= 1
    return m

def pct(w, n):
    return int(100 * w / n + 0.5)

counter = {"cve": 1000}
def new_cve():
    counter["cve"] += rng.randint(1, 37)
    return f"CVE-2099-{counter['cve']:05d}"

def cvss_for(prio, internet):
    if prio == "P0":       # P0 through KEV, so any score
        return round(rng.uniform(7.2, 9.8), 1)
    if prio == "P1":
        if not internet and rng.random() < 0.2:
            return round(rng.uniform(9.0, 9.8), 1)
        return round(rng.uniform(7.0, 8.9), 1)
    if prio == "P2":
        return round(rng.uniform(4.0, 6.9), 1)
    return round(rng.uniform(0.5, 3.9), 1)

# ---------------------------------------------------------------- Backstage
REPO_COUNTS = {"Payments": 16, "Listings": 20, "Search and Discovery": 17,
               "Mobile": 12, "Agent Tools": 14, "Data Platform": 15,
               "Infra Platform": 16}
REPO_WORDS = {
    "Payments": ["gateway", "ledger", "refunds", "payouts", "billing-api", "invoice-service",
                 "fraud-rules", "card-vault", "wallet", "settlement", "pricing", "tax-engine",
                 "checkout-web", "subscriptions", "recon-jobs", "payment-links"],
    "Listings": ["listing-api", "listing-web", "media-upload", "image-resizer", "moderation",
                 "listing-import", "price-history", "floorplans", "project-pages", "agent-feed",
                 "listing-events", "geo-tagging", "translations", "listing-admin", "dedupe-jobs",
                 "valuation-api", "virtual-tours", "listing-sitemap", "bulk-edit", "listing-alerts"],
    "Search and Discovery": ["search-api", "search-web", "ranking", "autocomplete", "indexer",
                             "recommendations", "saved-search", "map-search", "query-logs",
                             "synonyms", "search-gateway", "facets", "related-listings",
                             "location-graph", "trending", "seo-pages", "search-experiments"],
    "Mobile": ["app-config", "ios-app", "android-app", "push-service", "deep-links", "app-bff",
               "feature-flags", "crash-relay", "app-assets", "release-tools", "in-app-chat",
               "app-analytics"],
    "Agent Tools": ["crm-web", "crm-api", "lead-router", "agent-portal", "calendar-sync",
                    "messaging", "agent-billing", "reports-web", "lead-scoring", "agent-onboarding",
                    "contracts", "agent-mobile-api", "notifications", "agent-search"],
    "Data Platform": ["airflow-dags", "ingest-api", "warehouse-models", "event-collector",
                      "stream-processor", "data-catalog", "ml-features", "experiment-store",
                      "export-jobs", "bi-connectors", "schema-registry", "cdc-pipeline",
                      "data-quality", "lakehouse-jobs", "metrics-api"],
    "Infra Platform": ["terraform-modules", "k8s-manifests", "ci-runners", "base-images",
                       "service-mesh", "dns-automation", "secrets-operator", "observability",
                       "log-shipper", "cost-reports", "backup-jobs", "edge-proxy",
                       "auth-gateway", "platform-cli", "golden-paths", "status-page"],
}
UNOWNED_REPOS = ["legacy-reporting-tool", "old-agent-widget", "promo-microsite-2023",
                 "hackathon-chatbot", "migration-scripts", "test-harness-v1", "mailer-legacy"]

components, resources = [], []
team_repos = {t: [] for t in TEAMS}
for t in TEAMS:
    words = REPO_WORDS[t][:REPO_COUNTS[t]]
    for i, w in enumerate(words):
        name = w if t != "Payments" else f"payments-{w}" if not w.startswith("checkout") else w
        if t == "Mobile":
            name = f"mobile-{w}"
        internet = i % 5 in (0, 2)          # about 40% internet-facing
        components.append({
            "apiVersion": "backstage.io/v1alpha1", "kind": "Component",
            "metadata": {"name": name,
                         "annotations": {"github.com/project-slug": f"example-org/{name}",
                                         "example.com/exposure": "internet" if internet else "internal",
                                         "example.com/url": f"https://{name}.example.com" if internet else ""}},
            "spec": {"type": "service", "lifecycle": "production", "owner": f"group:{SLUG[t]}"},
        })
        team_repos[t].append((name, internet))
for i, name in enumerate(UNOWNED_REPOS):
    internet = i < 2
    components.append({
        "apiVersion": "backstage.io/v1alpha1", "kind": "Component",
        "metadata": {"name": name,
                     "annotations": {"github.com/project-slug": f"example-org/{name}",
                                     "example.com/exposure": "internet" if internet else "internal",
                                     "example.com/url": f"https://{name}.example.com" if internet else ""}},
        "spec": {"type": "service", "lifecycle": "deprecated"},   # no owner
    })

team_accounts = {t: [] for t in TEAMS}
ACCT_NO = {"Payments": 1, "Listings": 2, "Infra Platform": 3, "Search and Discovery": 4,
           "Mobile": 5, "Agent Tools": 6, "Data Platform": 7}
for t in TEAMS:
    for env, internet, off in (("prod", True, 0), ("staging", False, 10)):
        no = ACCT_NO[t] + off
        name = f"aws-account-{env}-{ACCT_NO[t]:02d}"
        acct_id = f"0000000{no:05d}"
        resources.append({
            "apiVersion": "backstage.io/v1alpha1", "kind": "Resource",
            "metadata": {"name": name, "annotations": {
                "aws.amazon.com/account-id": acct_id,
                "example.com/exposure": "internet" if internet else "internal"}},
            "spec": {"type": "aws-account", "owner": f"group:{SLUG[t]}"},
        })
        team_accounts[t].append((acct_id, name, internet))

team_hosts = {t: [f"{SLUG[t]}-ws-{n:03d}" for n in rng.sample(range(1, 200), 12)] for t in TEAMS}
for t in TEAMS:
    resources.append({
        "apiVersion": "backstage.io/v1alpha1", "kind": "Resource",
        "metadata": {"name": f"endpoints-{SLUG[t]}",
                     "annotations": {"example.com/exposure": "internal",
                                     "example.com/hosts": ",".join(team_hosts[t])}},
        "spec": {"type": "endpoint-group", "owner": f"group:{SLUG[t]}"},
    })
groups = [{"apiVersion": "backstage.io/v1alpha1", "kind": "Group",
           "metadata": {"name": SLUG[t], "title": t}, "spec": {"type": "team"}} for t in TEAMS]

# ---------------------------------------------------------------- hardened images tracker
tracker = []
for t in TEAMS:
    repos = [r for r, _ in team_repos[t]]
    for i in range(TEAM_T[t]["svc"]):
        svc = repos[i % len(repos)] + ("" if i < len(repos) else f"-worker{i // len(repos)}")
        migrated = i < TEAM_T[t]["dhi"]
        tracker.append({
            "service": svc, "team": t,
            "base_image": "dhi.io/" + rng.choice(["python:3.13", "node:22", "golang:1.25", "java:21"])
                          if migrated else rng.choice(["python:3.11-slim", "node:20", "ubuntu:22.04",
                                                       "openjdk:17", "alpine:3.18"]),
            "on_hardened_image": "yes" if migrated else "no",
            "migrated_on": iso(AS_OF - timedelta(days=rng.randint(3, 120))) if migrated else "",
            "target_quarter": "" if migrated else rng.choice(["2026-Q4", "2026-Q4", "2027-Q1"]),
        })

# ---------------------------------------------------------------- allocate open findings
past_p0_src = {s: 0 for s in SRC_T}
for (t, s), n in PAST_P0_FIXED.items():
    past_p0_src[s] += n

cat = {}   # per source: counts of each category
for s, (op, p0, p1, past) in SRC_T.items():
    un = UNOWNED_SRC.get(s, 0)
    np0_past = past - past_p0_src[s]
    p23_open = op - p0 - p1
    past_p1 = min(p1, max(np0_past - (p23_open - un), round(np0_past * 0.4)))
    past_p23 = np0_past - past_p1
    cat[s] = dict(p0_within=p0 - past_p0_src[s], np0_past=np0_past, past_p1=past_p1,
                  past_p23=past_p23, p1_within=p1 - past_p1, p23_within=p23_open - past_p23,
                  unowned=un)
    assert cat[s]["p23_within"] >= un and min(cat[s].values()) >= 0, (s, cat[s])

team_p0_rem = {t: TEAM_T[t]["p0"] - sum(n for (tt, _), n in PAST_P0_FIXED.items() if tt == t)
               for t in TEAMS}
m_p0 = fill(team_p0_rem, {s: cat[s]["p0_within"] for s in SRC_T})
team_past_rem = {t: TEAM_T[t]["past"] - sum(n for (tt, _), n in PAST_P0_FIXED.items() if tt == t)
                 for t in TEAMS}
m_past = fill(team_past_rem, {s: cat[s]["np0_past"] for s in SRC_T})
team_rest = {t: TEAM_T[t]["open"] - TEAM_T[t]["p0"] - team_past_rem[t] for t in TEAMS}
m_rest = fill(team_rest, {s: cat[s]["p1_within"] + cat[s]["p23_within"] - cat[s]["unowned"]
                          for s in SRC_T})

# Build the list of (team, source, priority, past) specs
specs = []
for (t, s), n in PAST_P0_FIXED.items():
    for _ in range(n):
        specs.append(dict(team=t, source=s, prio="P0", past=True))
for (t, s), n in m_p0.items():
    for _ in range(n):
        specs.append(dict(team=t, source=s, prio="P0", past=False))
for s in SRC_T:
    past_list = ["P1"] * cat[s]["past_p1"] + [
        "P3" if rng.random() < 0.15 else "P2" for _ in range(cat[s]["past_p23"])]
    rng.shuffle(past_list)
    for t in TEAMS:
        for _ in range(m_past[(t, s)]):
            specs.append(dict(team=t, source=s, prio=past_list.pop(), past=True))
    rest_list = ["P1"] * cat[s]["p1_within"] + [
        "P3" if rng.random() < 0.25 else "P2"
        for _ in range(cat[s]["p23_within"] - cat[s]["unowned"])]
    rng.shuffle(rest_list)
    for t in TEAMS:
        for _ in range(m_rest[(t, s)]):
            specs.append(dict(team=t, source=s, prio=rest_list.pop(), past=False))
    for _ in range(cat[s]["unowned"]):
        specs.append(dict(team=None, source=s, prio=rng.choice(["P2", "P2", "P3"]), past=False))
assert len(specs) == sum(v[0] for v in SRC_T.values()) == 1339

# ---------------------------------------------------------------- dates
def first_seen_for(prio, past, days_over=None):
    sla = SLA_DAYS[prio]
    if past:
        over = days_over if days_over is not None else rng.randint(1, 75 if prio != "P3" else 40)
        return AS_OF - timedelta(days=sla + over)
    return AS_OF - timedelta(days=rng.randint(0, sla - 1))

# ---------------------------------------------------------------- raw exports
kev = []                       # mock KEV catalogue entries
raw = {k: [] for k in ["sonarqube", "dependabot", "trivy", "acunetix", "vapt",
                       "securityhub", "cnapp", "edr"]}
open_ids = []                  # (fingerprint, team, prio) for Jira
kev_past_days = [8, 10, 12]    # Payments: days past SLA for the three KEV findings
kev_first_seen = [date(2026, 11, 8), date(2026, 11, 3), date(2026, 10, 30)]
kev_added_past = [date(2026, 11, 12), date(2026, 11, 10), date(2026, 11, 8)]

SONAR_SEV = {"P0": "BLOCKER", "P1": "CRITICAL", "P2": "MAJOR", "P3": "MINOR"}
SIMPLE_SEV = {"P0": "Critical", "P1": "High", "P2": "Medium", "P3": "Low"}
SONAR_RULES = ["javasecurity:S3649", "pythonsecurity:S2076", "javascript:S5247", "java:S2068",
               "python:S4790", "typescript:S5131", "java:S5144", "python:S5332", "go:S4423"]
DAST_NAMES = {"P0": ["SQL injection", "Remote code execution via template injection"],
              "P1": ["Stored cross-site scripting", "Server-side request forgery",
                     "Insecure direct object reference"],
              "P2": ["Reflected cross-site scripting", "Missing CSRF token", "Open redirect",
                     "Weak TLS configuration"],
              "P3": ["Cookie without Secure flag", "Server version disclosure", "Missing HSTS header"]}
CSPM_TITLES = {"P0": ["Security group allows 0.0.0.0/0 to port 22 on internet-facing host",
                      "S3 bucket with public write access"],
               "P1": ["S3 bucket allows public read", "IAM user with administrator access and no MFA",
                      "RDS snapshot shared publicly"],
               "P2": ["CloudTrail log file validation disabled", "EBS volume not encrypted",
                      "Access key older than 90 days"],
               "P3": ["S3 bucket versioning disabled", "VPC flow logs disabled in unused region"]}
VAPT_TITLES = {"P0": ["Authentication bypass on partner login"],
               "P1": ["Broken object-level authorisation on listing API", "Privilege escalation via role parameter"],
               "P2": ["Verbose error messages reveal stack traces", "Rate limiting missing on OTP endpoint"],
               "P3": ["Clickjacking on static pages", "Directory listing on asset host"]}
PKGS = [("npm", "example-http-client"), ("npm", "fast-template"), ("pip", "yamlish"),
        ("pip", "imgproc"), ("maven", "org.example:json-core"), ("maven", "org.example:xml-parser"),
        ("go", "github.com/example/jwt"), ("npm", "deep-merge-lite"), ("pip", "reqlib")]
EDR_APPS = ["Chrome", "Zoom", "7-Zip", "Java Runtime", "VS Code", "Slack", "Firefox", "Docker Desktop"]

ids = {k: 0 for k in raw}
def nid(k):
    ids[k] += 1
    return ids[k]

def pick_repo(team, need_internet=None):
    pool = team_repos[team] if team else [(r, i < 2) for i, r in enumerate(UNOWNED_REPOS)]
    if need_internet is not None:
        pool = [p for p in pool if p[1] == need_internet] or pool
    return rng.choice(pool)

kev_i = 0
EX3 = {"done": False}
for sp in specs:
    t, s, prio, past = sp["team"], sp["source"], sp["prio"], sp["past"]
    fs = first_seen_for(prio, past)
    kev_added = None
    if s == "Trivy" and prio == "P0" and not past:
        fs = AS_OF
    if prio == "P0" and s in ("Dependabot", "SentinelOne CNAPP"):
        if past:
            fs, kev_added = kev_first_seen[kev_i], kev_added_past[kev_i]
            kev_i += 1
        else:
            kev_added = AS_OF - timedelta(days=rng.randint(0, 6))
            fs = min(kev_added, AS_OF - timedelta(days=rng.randint(0, 40)))

    if s == "Dependabot":
        repo, internet = pick_repo(t, False if prio != "P0" else None)
        if prio == "P0" and past and kev_added == date(2026, 11, 12):
            repo, internet = "payments-gateway", True      # appendix example 1
        cve = new_cve()
        eco, pkg = rng.choice(PKGS)
        n = nid("dependabot")
        if kev_added:
            kev.append({"cveID": cve, "vendorProject": "Example", "product": pkg,
                        "dateAdded": iso(kev_added), "knownRansomwareCampaignUse": "Unknown"})
        raw["dependabot"].append({
            "number": n, "state": "open", "created_at": iso(fs) + "T04:12:00Z",
            "repository": {"name": repo, "full_name": f"example-org/{repo}"},
            "dependency": {"package": {"ecosystem": eco, "name": pkg}, "manifest_path": "lockfile"},
            "security_advisory": {"cve_id": cve, "summary": f"Vulnerability in {pkg}",
                                  "cvss": {"score": 9.8 if repo == "payments-gateway" and kev_added == date(2026, 11, 12)
                                            else cvss_for(prio, internet)}},
            "html_url": f"https://github.com/example-org/{repo}/security/dependabot/{n}"})
        fp = f"dependabot:{repo}#{n}"
    elif s == "SonarQube":
        repo, internet = pick_repo(t, True if prio == "P0" else (False if prio == "P1" and rng.random() < .3 else None))
        sev = SONAR_SEV[prio]
        if prio == "P1" and not internet and rng.random() < 0.3:
            sev = "BLOCKER"                     # critical on an internal repo is P1
        if prio != "P0" and internet and sev == "BLOCKER":
            sev = "CRITICAL"
        key = f"AZ{nid('sonarqube'):06d}"
        raw["sonarqube"].append({
            "key": key, "rule": rng.choice(SONAR_RULES), "severity": sev, "type": "VULNERABILITY",
            "project": repo, "component": f"{repo}:src/{rng.choice(['api', 'core', 'web'])}/module.py",
            "status": "OPEN", "creationDate": iso(fs) + "T09:30:00+0000",
            "message": "Security hotspot confirmed as vulnerability"})
        fp = f"sonarqube:{key}"
    elif s == "Trivy":
        repo, internet = pick_repo(t)
        verified = prio == "P0"
        n = nid("trivy")
        raw["trivy"].append({
            "ArtifactName": f"example-org/{repo}", "ArtifactType": "repository",
            "Results": [{"Target": rng.choice(["config/test.env", "scripts/deploy.sh", "src/settings.py"]),
                         "Class": "secret",
                         "Secrets": [{"RuleID": rng.choice(["generic-api-key", "aws-access-key-id",
                                                            "slack-webhook-url", "private-key"]),
                                      "Category": "secret", "Severity": "CRITICAL" if verified else "HIGH",
                                      "Title": "Exposed secret", "StartLine": rng.randint(3, 200),
                                      "x_finding_id": f"TRV-S-{n:04d}",
                                      "x_first_seen": iso(fs), "x_verified": verified}]}]})
        fp = f"trivy:TRV-S-{n:04d}"
    elif s == "Acunetix":
        repo, internet = pick_repo(t, True)
        n = nid("acunetix")
        raw["acunetix"].append({
            "Vulnerability ID": f"ACX-{n:05d}", "Target URL": f"https://{repo}.example.com",
            "Name": rng.choice(DAST_NAMES[prio]), "Severity": SIMPLE_SEV[prio] if prio != "P3"
            else rng.choice(["Low", "Informational"]),
            "First Seen": iso(fs), "Status": "Open"})
        fp = f"acunetix:ACX-{n:05d}"
    elif s == "VAPT":
        external = prio == "P0" or rng.random() < 0.5
        repo, internet = pick_repo(t, external)
        n = nid("vapt")
        cv = cvss_for(prio, internet) if prio != "P0" else round(rng.uniform(9.0, 9.8), 1)
        raw["vapt"].append({
            "finding_id": f"VAPT-26-{n:03d}", "engagement": "external" if external else "internal",
            "asset": repo, "title": rng.choice(VAPT_TITLES[prio]), "severity": SIMPLE_SEV[prio],
            "cvss": cv, "reported_on": iso(fs), "status": "open"})
        fp = f"vapt:VAPT-26-{n:03d}"
    elif s == "AWS CSPM":
        accts = team_accounts[t]
        if prio == "P0":
            accts = [a for a in accts if a[2]] or accts
        acct_id, acct_name, internet = rng.choice(accts)
        label = {"P0": "CRITICAL", "P1": "HIGH", "P2": "MEDIUM", "P3": "LOW"}[prio]
        if prio == "P1" and not internet and rng.random() < 0.2:
            label = "CRITICAL"
        if prio != "P0" and internet and label == "CRITICAL":
            label = "HIGH"
        n = nid("securityhub")
        title = rng.choice(CSPM_TITLES[prio])
        if t == "Infra Platform" and prio == "P1" and not past and not EX3["done"]:
            acct_id, acct_name, internet = [a for a in team_accounts[t] if a[2]][0]
            label, title, fs, EX3["done"] = "HIGH", "S3 bucket allows public read", date(2026, 11, 2), True
        raw["securityhub"].append({
            "Id": f"arn:aws:securityhub:ap-southeast-1:{acct_id}:finding/mock-{n:05d}",
            "AwsAccountId": acct_id, "Title": title,
            "Severity": {"Label": label}, "FirstObservedAt": iso(fs) + "T00:00:00Z",
            "Workflow": {"Status": "NEW"}, "RecordState": "ACTIVE",
            "Resources": [{"Type": "AwsS3Bucket", "Id": f"arn:aws:s3:::mock-bucket-{n}"}]})
        fp = f"securityhub:mock-{n:05d}"
    elif s == "SentinelOne CNAPP":
        repo, internet = pick_repo(t, False if prio != "P0" else None)
        cve = new_cve()
        n = nid("cnapp")
        if kev_added:
            kev.append({"cveID": cve, "vendorProject": "Example", "product": "base image package",
                        "dateAdded": iso(kev_added), "knownRansomwareCampaignUse": "Unknown"})
        digest = "sha256:" + "".join(rng.choice("0123456789abcdef") for _ in range(16))
        raw["cnapp"].append({
            "finding_id": f"CN-{n:05d}", "image": f"registry.example.com/{repo}",
            "image_digest": digest, "workload": f"{repo}-deployment", "cve": cve,
            "cvss": cvss_for(prio, internet), "first_detected": iso(fs), "status": "open"})
        fp = f"cnapp:CN-{n:05d}"
        sp["_dupe_candidate"] = (prio != "P0", raw["cnapp"][-1], repo)
    else:  # SentinelOne EDR
        host = rng.choice(team_hosts[t])
        n = nid("edr")
        raw["edr"].append({
            "id": f"EDR-{n:05d}", "endpoint": host, "application": rng.choice(EDR_APPS),
            "cve": new_cve(), "cvss": cvss_for(prio, False), "first_detected": iso(fs),
            "status": "open"})
        fp = f"edr:EDR-{n:05d}"
    if t:
        open_ids.append((fp, t, prio))

# Payments KEV finding used in the doc's appendix (first seen 8 Nov, KEV 12 Nov)
assert kev_i == 3

# ---------------------------------------------------------------- Trivy image rows that duplicate CNAPP
cands = [sp["_dupe_candidate"] for sp in specs if sp.get("_dupe_candidate", (False,))[0]]
dupes = rng.sample(cands, 19)
twice = set(rng.sample(range(19), 3))          # 19 issues, 22 Trivy rows
for i, (_, cn, repo) in enumerate(dupes):
    for _ in range(2 if i in twice else 1):
        n = nid("trivy")
        raw["trivy"].append({
            "ArtifactName": cn["image"], "ArtifactType": "container_image",
            "Metadata": {"RepoDigests": [f"{cn['image']}@{cn['image_digest']}"]},
            "Results": [{"Target": cn["image"], "Class": "os-pkgs",
                         "Vulnerabilities": [{"VulnerabilityID": cn["cve"], "PkgName": "libexample",
                                              "Severity": "HIGH", "CVSS": {"nvd": {"V3Score": cn["cvss"]}},
                                              "x_finding_id": f"TRV-I-{n:04d}",
                                              "x_first_seen": cn["first_detected"]}]}]})

# Noise: KEV entries that match nothing in our estate
for _ in range(40):
    kev.append({"cveID": new_cve(), "vendorProject": "Example", "product": "unrelated",
                "dateAdded": iso(AS_OF - timedelta(days=rng.randint(1, 400))),
                "knownRansomwareCampaignUse": "Unknown"})

# ---------------------------------------------------------------- Jira tickets
jira = []
conflict_pool = [x for x in open_ids if x[2] in ("P1", "P2")]
conflicts = set(fp for fp, _, _ in rng.sample(conflict_pool, 5))
for k, (fp, t, prio) in enumerate(open_ids):
    if prio in ("P0", "P1") or fp in conflicts or rng.random() < 0.3:
        status = "Done" if fp in conflicts else rng.choice(["To Do", "In Progress", "In Review"])
        jira.append({"key": f"SEC-{4000 + k}", "finding_fingerprint": fp, "team": t,
                     "status": status, "updated": iso(AS_OF - timedelta(days=rng.randint(0, 10)))})

# ---------------------------------------------------------------- scan runs (stale data check)
scan_runs = []
for c in components:
    url = c["metadata"]["annotations"]["example.com/url"]
    if url:
        scan_runs.append({"source": "Acunetix", "target": url,
                          "last_successful_scan": iso(AS_OF - timedelta(days=rng.randint(0, 6))),
                          "expected_cadence_days": 14})
acx_targets_with_findings = sorted({r["Target URL"] for r in raw["acunetix"]})
for url in rng.sample(acx_targets_with_findings, 2):
    for r in scan_runs:
        if r["target"] == url:
            r["last_successful_scan"] = iso(AS_OF - timedelta(days=rng.randint(17, 22)))
for src, cad in (("SonarQube", 1), ("Dependabot", 1), ("Trivy", 1), ("AWS CSPM", 1),
                 ("SentinelOne CNAPP", 1), ("SentinelOne EDR", 1), ("VAPT", 180)):
    scan_runs.append({"source": src, "target": "all",
                      "last_successful_scan": iso(AS_OF if cad == 1 else date(2026, 9, 15)),
                      "expected_cadence_days": cad})

# ---------------------------------------------------------------- closed findings (trailing 90 days)
def solve(level):
    idx = 0 if level == "P0" else 1
    lo, hi = (8, 40) if level == "P0" else (40, 160)
    size = {t: TEAM_T[t]["open"] for t in TEAMS}
    for _ in range(200000):
        picks = {}
        for t in TEAMS:
            target = TEAM_SLA[t][idx]
            base = int(size[t] / 260 * (hi + lo) / 2)
            for _ in range(200):
                n = max(lo, min(hi, base + rng.randint(-8, 8) * (1 if level == "P0" else 3)))
                w = round(n * target / 100)
                if pct(w, n) == target and w < n:
                    picks[t] = (n, w)
                    break
        if len(picks) == len(TEAMS):
            n_all = sum(n for n, _ in picks.values())
            w_all = sum(w for _, w in picks.values())
            if pct(w_all, n_all) == ORG_SLA[idx]:
                return picks
    raise SystemExit(f"no solution for {level}")

closed = []
cid = 0
src_weights = {"P0": (["Dependabot", "SentinelOne CNAPP", "SonarQube", "AWS CSPM", "Trivy", "Acunetix"],
                      [40, 18, 12, 12, 10, 8]),
               "P1": (["Dependabot", "SonarQube", "SentinelOne CNAPP", "AWS CSPM", "Acunetix",
                       "VAPT", "SentinelOne EDR"], [45, 16, 14, 12, 5, 3, 5])}
for level in ("P0", "P1"):
    for t, (n, w) in solve(level).items():
        for k in range(n):
            cid += 1
            within = k < w
            sla = SLA_DAYS[level]
            closed_at = AS_OF - timedelta(days=rng.randint(0, 89))
            took = rng.randint(1, sla) if within else sla + rng.randint(1, 25)
            first = closed_at - timedelta(days=took)
            src = rng.choices(*src_weights[level])[0]
            closed.append({"finding_id": f"hist-{cid:05d}", "source": src, "team": t,
                           "priority": level, "sla_start": iso(first),
                           "sla_due": iso(first + timedelta(days=sla)), "closed_at": iso(closed_at)})
# Mobile secret from the report: rotated within 6 hours. Replace one closed Mobile P0
for c in closed:
    if c["team"] == "Mobile" and c["priority"] == "P0" and c["closed_at"] <= c["sla_due"]:
        c.update(finding_id="trivy:TRV-S-0099", source="Trivy", sla_start="2026-11-25",
                 sla_due="2026-11-26", closed_at="2026-11-25",
                 note="Verified API key in mobile-app-config; rotated within 6 hours")
        break

# ---------------------------------------------------------------- last week's metrics snapshot
snapshot = {
    "as_of": "2026-11-20",
    "org": {"open_p0": 24, "p0_closed_within_sla_pct": 76, "p1_closed_within_sla_pct": 71,
            "past_sla": 171, "repos_with_owner_pct": 91,
            "hardened_images": {"migrated": 41, "total": 120}},
    "teams": {"Payments": {"past_sla": 33}, "Listings": {"past_sla": 38},
              "Search and Discovery": {"past_sla": 28}, "Mobile": {"past_sla": 19},
              "Agent Tools": {"past_sla": 18}, "Data Platform": {"past_sla": 19},
              "Infra Platform": {"past_sla": 16}},
}

# ---------------------------------------------------------------- write files
def wjson(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n")

def wcsv(path, rows, fields=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = fields or list(rows[0].keys())
    with path.open("w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        wr.writeheader()
        wr.writerows(rows)

R = OUT / "raw"
wjson(R / "sonarqube_issues.json", {"total": len(raw["sonarqube"]), "issues": raw["sonarqube"]})
wjson(R / "dependabot_alerts.json", raw["dependabot"])
wjson(R / "trivy_results.json", raw["trivy"])
wcsv(R / "acunetix_vulnerabilities.csv", raw["acunetix"])
wcsv(R / "vapt_findings.csv", raw["vapt"])
wjson(R / "aws_securityhub_findings.json", {"Findings": raw["securityhub"]})
wcsv(R / "sentinelone_cnapp_findings.csv", raw["cnapp"])
wcsv(R / "sentinelone_edr_vulnerabilities.csv", raw["edr"])
wjson(R / "export_manifest.json", {
    "exported_at": "2026-11-27T23:00:00Z",
    "record_counts": {"SonarQube": len(raw["sonarqube"]), "Dependabot": len(raw["dependabot"]),
                      "Trivy": len(raw["trivy"]), "Acunetix": len(raw["acunetix"]),
                      "VAPT": len(raw["vapt"]), "AWS CSPM": len(raw["securityhub"]),
                      "SentinelOne CNAPP": len(raw["cnapp"]), "SentinelOne EDR": len(raw["edr"])}})
wjson(OUT / "backstage_catalog.json", {"items": groups + components + resources})
wjson(OUT / "cisa_kev_mock.json", {"title": "MOCK Known Exploited Vulnerabilities Catalog",
                                   "catalogVersion": "2026.11.27", "vulnerabilities": kev})
wcsv(OUT / "hardened_images_tracker.csv", tracker)
wcsv(OUT / "jira_security_tickets.csv", jira)
wcsv(OUT / "scan_runs.csv", scan_runs)
wcsv(OUT / "closed_findings_90d.csv", closed,
     ["finding_id", "source", "team", "priority", "sla_start", "sla_due", "closed_at", "note"])
wjson(OUT / "snapshots" / "metrics_2026-11-20.json", snapshot)
print(f"Mock data written to {OUT}/ (seed {SEED})")
