#!/usr/bin/env python3
"""
avid_doctor.py - turns Avid/Pro Tools logs into a plain-language diagnosis.

Usage:
    python3 avid_doctor.py Avid_Logs_20261216_143000.zip     # zip from collect_avid_logs.command
    python3 avid_doctor.py ./some_folder                      # or an unzipped folder
    python3 avid_doctor.py bundle.zip --json findings.json    # also save results as JSON
                                                              # (this is what we'll push to Grafana later)

Only the Python standard library is used, so nothing to install.
The problem patterns live in rules.json - edit that file to teach it new problems.
"""
import argparse
import base64
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request
import zipfile
from urllib.parse import urlparse
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_BYTES = 20_000_000                            # never read more than 20 MB per file
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
MIN_READ_MB_S = 150                               # video read speed below this is "slow"


# ----------------------------------------------------------------- loading
def load_bundle(path):
    """Read every file. Returns (texts, mtimes): {file name: text} and {file name: last-modified epoch}.
    Zips are read in memory, never extracted, because logs come from other machines."""
    p = Path(path)
    bundle, mtimes = {}, {}
    if p.is_file() and zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                if not info.is_dir():
                    with z.open(info) as f:
                        bundle[info.filename] = f.read(MAX_BYTES).decode("utf-8", "replace")
                    mtimes[info.filename] = time.mktime(info.date_time + (0, 0, -1))
    elif p.is_dir():
        for f in p.rglob("*"):
            if f.is_file() and not f.name.startswith("."):
                with open(f, "rb") as fh:
                    bundle[str(f.relative_to(p))] = fh.read(MAX_BYTES).decode("utf-8", "replace")
                mtimes[str(f.relative_to(p))] = f.stat().st_mtime
    else:
        sys.exit(f"Can't read '{path}' - give me the zip or the folder.")
    return bundle, mtimes


# ----------------------------------------------------------------- 'resolved' baseline
# "Mark resolved" saves the current time. Later scans ignore files older than that, so old
# crash reports and logs stop showing up. If a NEW problem appears afterwards, it shows up fresh.
STATE_FILE = Path.home() / ".avid_doctor_state.json"


def get_baseline():
    try:
        return json.loads(STATE_FILE.read_text()).get("resolved_at")
    except (OSError, ValueError):
        return None


def set_baseline(when):
    if when is None:
        STATE_FILE.unlink(missing_ok=True)
    else:
        STATE_FILE.write_text(json.dumps({"resolved_at": when}))


def drop_old_files(bundle, mtimes, baseline):
    """Remove files last modified before the baseline. Returns how many were ignored."""
    old = [n for n in bundle if mtimes.get(n, baseline) < baseline]
    for n in old:
        del bundle[n]
    return len(old)


# ----------------------------------------------------------------- matching
def find_first(pattern, bundle):
    """Search every file for a regex. Return (file, the matching line) or None."""
    rx = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    for name, text in bundle.items():
        m = rx.search(text)
        if m:
            # Grab the whole line where the match ENDS (it's the most informative one).
            end = max(m.end() - 1, m.start())
            line_start = text.rfind("\n", 0, end) + 1
            line_end = text.find("\n", end)
            line = text[line_start: line_end if line_end != -1 else len(text)]
            return name, line.strip()[:220]
    return None


def count_matches(pattern, bundle):
    """How many times does a regex match across all files? Returns (total, first file with a hit)."""
    rx = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    total, first = 0, None
    for name, text in sorted(bundle.items()):
        n = sum(1 for _ in rx.finditer(text))
        if n and first is None:
            first = name
        total += n
    return total, first


def check_rule(rule, bundle):
    """Return a list of evidence strings if the rule fires, or None if it doesn't."""
    evidence = []

    # 'all': every pattern must be found somewhere
    for pat in rule.get("all", []):
        hit = find_first(pat, bundle)
        if not hit:
            return None
        evidence.append(f"{hit[0]}: {hit[1]}")

    # 'any': at least one pattern must be found
    if rule.get("any"):
        hits = [h for h in (find_first(p, bundle) for p in rule["any"]) if h]
        if not hits:
            return None
        evidence.append(f"{hits[0][0]}: {hits[0][1]}")

    # 'count': a pattern must appear at least N times (catches loops that repeat forever)
    for c in rule.get("count", []):
        total, first = count_matches(c["pattern"], bundle)
        if total < c["at_least"]:
            return None
        evidence.append(f"{total} matches, first in {first}")

    # 'files_lacking': file NAME matches but its TEXT lacks a pattern (e.g. a log with no clean-ending marker)
    fl = rule.get("files_lacking")
    if fl:
        bad = []
        for name in sorted(bundle):
            if re.search(fl["name"], name, re.I) and not re.search(fl["text"], bundle[name], re.I):
                last = ""
                if fl.get("last_match"):
                    found = re.findall(fl["last_match"], bundle[name])
                    last = f"  (last clock time in log: {found[-1]})" if found else ""
                bad.append(f"{name}{last}")
        if not bad:
            return None
        evidence.extend(bad[:5])

    # 'files': at least one file NAME must match (e.g. a crash report exists)
    if rule.get("files"):
        names = [n for n in bundle if any(re.search(p, n, re.I) for p in rule["files"])]
        if not names:
            return None
        evidence.append(f"{len(names)} file(s), e.g. {names[0]}")

    return evidence or None


def check_read_speed(bundle):
    """Custom check (needs a number comparison, so it doesn't fit rules.json).
    Parses the dd line like '(2600000000 bytes/sec)' written by the collector script."""
    hit = find_first(r"\((\d+) bytes/sec\)", bundle)
    if not hit:
        return None
    mb_s = int(re.search(r"\((\d+) bytes/sec\)", hit[1]).group(1)) / 1_000_000
    if mb_s >= MIN_READ_MB_S:
        return None
    return {
        "id": "slow_video_read", "title": "The video file reads slowly", "severity": "high",
        "what": f"The test read the video at only {mb_s:.0f} MB/s.",
        "why": "Video playback needs fast, steady reads. A slow drive or a busy scanner causes lag and engine stops.",
        "fix": "Move the video to the fastest local drive (internal SSD) and retest.",
        "evidence": [f"{hit[0]}: {hit[1]}"], "verified": False,
    }


# ----------------------------------------------------------------- Grafana Cloud (Loki) push
def loki_payload(findings, host, include_evidence=False, is_test=False):
    """Build the JSON Loki expects (same shape as the Swift app).
    One 'stream' per finding, plus a 'scan_complete' stream so dashboards can tell
    'scan ran, all clear' from 'no scan happened'. Keep labels few and fixed."""
    ts = str(time.time_ns())                      # Loki wants NANOSECONDS, as a string
    streams = []
    for f in findings:
        body = {"title": f["title"], "what": f["what"], "verified": f["verified"]}
        if include_evidence:                      # off by default: evidence can contain paths/usernames
            body["evidence"] = f["evidence"]
        streams.append({
            "stream": {"app": "avid_doctor", "host": host, "severity": f["severity"], "finding_id": f["id"]},
            "values": [[ts, json.dumps(body, sort_keys=True)]],
        })
    summary = {"findings": len(findings), "high": sum(f["severity"] == "high" for f in findings), "test": is_test}
    streams.append({
        "stream": {"app": "avid_doctor", "host": host, "severity": "info", "finding_id": "scan_complete"},
        "values": [[ts, json.dumps(summary, sort_keys=True)]],
    })
    return {"streams": streams}


def loki_endpoint(base):
    """Add the push path. https only (a token is sent), except localhost for testing."""
    url = base.strip().rstrip("/")
    if not url.endswith("/loki/api/v1/push"):
        url += "/loki/api/v1/push"
    u = urlparse(url)
    local = u.hostname in ("localhost", "127.0.0.1")
    if not u.hostname or not (u.scheme == "https" or (u.scheme == "http" and local)):
        sys.exit("Grafana URL must start with https:// (copy it from your Grafana Cloud Loki details).")
    return url


def push_to_loki(findings, include_evidence=False, is_test=False):
    """Credentials come from environment variables so they never end up in shell history or git:
        export GRAFANA_LOKI_URL="https://logs-prod-012.grafana.net"
        export GRAFANA_LOKI_USER="123456"          (the Loki 'User' number)
        export GRAFANA_LOKI_TOKEN="glc_..."        (token with logs:write)"""
    base, user, token = (os.environ.get(k) for k in
                         ("GRAFANA_LOKI_URL", "GRAFANA_LOKI_USER", "GRAFANA_LOKI_TOKEN"))
    if not (base and user and token):
        sys.exit("Set GRAFANA_LOKI_URL, GRAFANA_LOKI_USER and GRAFANA_LOKI_TOKEN first (see --help).")
    payload = loki_payload(findings, socket.gethostname(), include_evidence, is_test)
    req = urllib.request.Request(
        loki_endpoint(base), data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:      # Loki answers 204 on success
            print(f"Sent {len(payload['streams'])} stream(s) to Grafana (HTTP {r.status}).")
    except urllib.error.HTTPError as e:
        hints = {401: "wrong User ID or token (token needs logs:write)",
                 403: "wrong User ID or token (token needs logs:write)",
                 404: "URL not recognised - check it matches your Loki URL",
                 429: "rate limited - try again in a minute"}
        sys.exit(f"Grafana push failed: HTTP {e.code} - {hints.get(e.code, e.read()[:120].decode(errors='replace'))}")
    except urllib.error.URLError as e:
        sys.exit(f"Grafana push failed: {e.reason} (is this network allowed to reach grafana.net?)")


# ----------------------------------------------------------------- main
def diagnose(bundle, rules):
    findings = []
    for rule in rules:
        evidence = check_rule(rule, bundle)
        if evidence:
            findings.append({**{k: rule[k] for k in
                                ("id", "title", "severity", "what", "why", "fix", "verified")},
                             "evidence": evidence})
    slow = check_read_speed(bundle)
    if slow:
        findings.append(slow)
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    return findings


def describe_sources(bundle, mtimes):
    """Group files into human-readable sources so the report can PROVE what was read."""
    kinds = [
        ("Pro Tools session traces", r"Pro_Tools_\d{4}_\d\d_\d\d_[\d_]+\.txt$"),
        ("Avid Link / Application Manager logs", r"\d+_[A-Za-z]{3}_\d{4}_[\d-]+\.log$"),
        ("Crash reports", r"(^|/)crashes/"),
        ("Unified (system) log", r"unified_log"),
        ("System info", r"System_Info"),
        ("Collector notes (where files were found)", r"paths_found"),
    ]
    groups = {}
    for name in bundle:
        label = next((k for k, rx in kinds if re.search(rx, name, re.I)), "Other files")
        groups.setdefault(label, []).append(name)
    rows = []
    for label, names in sorted(groups.items()):
        names.sort(key=lambda n: (mtimes.get(n, 0), n))
        newest = names[-1]
        lines = [l for l in bundle[newest].splitlines() if l.strip()]
        sample = lines[-1].strip()[:110] if lines else "(empty file)"
        span = ""
        if mtimes.get(names[0]):
            fmt = lambda t: time.strftime("%b %d %H:%M", time.localtime(t))
            span = f"{fmt(mtimes[names[0]])} -> {fmt(mtimes[newest])}"
        rows.append((label, len(names), span, newest, sample))
    return rows


def print_sources(bundle, mtimes):
    print("What I read:")
    rows = describe_sources(bundle, mtimes)
    if not rows:
        print("  NOTHING - no log files were found. This scan proves nothing; check the folder/zip.")
    for label, n, span, newest, sample in rows:
        print(f"  [OK] {label}: {n} file(s) {span}")
        print(f"       newest: {newest}")
        print(f"       last line: {sample}")
    names = " ".join(bundle)
    if not re.search(r"Pro_Tools_\d{4}_", names):
        print("  [!] No Pro Tools session traces here - I can't see Pro Tools' own log, so crashes won't be detected.")
    print()


def print_report(findings, file_count, baseline=None):
    print(f"\nScanned {file_count} files.\n")
    if not findings:
        print("No known problem pattern found." + (" Nothing new since you marked it resolved - looks fixed." if baseline else ""))
        print("That doesn't mean it's fine - send the zip over so we can add a rule for it.\n")
        return
    icons = {"high": "[HIGH]  ", "medium": "[MEDIUM]", "low": "[LOW]   ", "info": "[INFO]  "}
    for n, f in enumerate(findings, 1):
        print(f"{n}. {icons.get(f['severity'], '')} {f['title']}")
        print(f"   What:  {f['what']}")
        print(f"   Why:   {f['why']}")
        print(f"   Try:   {f['fix']}")
        for e in f["evidence"]:
            print(f"   Proof: {e}")
        if not f["verified"]:
            print("   (~ rule is still a guess, not yet confirmed against real logs)")
        print()


def main():
    ap = argparse.ArgumentParser(description="Plain-language Avid log diagnosis")
    ap.add_argument("source", nargs="?", help="zip from collect_avid_logs.command, or an unzipped folder")
    ap.add_argument("--json", metavar="FILE", help="also write findings to this JSON file")
    ap.add_argument("--push", action="store_true", help="send findings to Grafana Cloud Loki (needs GRAFANA_LOKI_* env vars)")
    ap.add_argument("--push-test", action="store_true", help="send only a test ping to Grafana, then exit")
    ap.add_argument("--include-evidence", action="store_true", help="also send log snippets (may contain file paths/usernames)")
    ap.add_argument("--mark-resolved", action="store_true",
                    help="record 'fixed as of now': future scans ignore older logs and crash reports")
    ap.add_argument("--reset-resolved", action="store_true", help="forget the resolved marker; scan everything again")
    ap.add_argument("--rules", default=str(HERE / "rules.json"), help="path to rules.json")
    args = ap.parse_args()

    if args.push_test:
        push_to_loki([], is_test=True)
        return
    if args.mark_resolved:
        set_baseline(time.time())
        print("Marked resolved. Scans from now on ignore logs and crash reports older than this moment.")
        return
    if args.reset_resolved:
        set_baseline(None)
        print("Resolved marker cleared. Scans will look at everything again.")
        return
    if not args.source:
        ap.error("give me the zip or folder to analyze")
    bundle, mtimes = load_bundle(args.source)
    baseline = get_baseline()
    ignored = drop_old_files(bundle, mtimes, baseline) if baseline else 0
    if baseline:
        when = time.strftime("%b %d %H:%M", time.localtime(baseline))
        print(f"\nMarked resolved at {when}: ignoring {ignored} older file(s).")
    rules = json.loads(Path(args.rules).read_text())["rules"]
    findings = diagnose(bundle, rules)
    print_sources(bundle, mtimes)
    print_report(findings, len(bundle), baseline)

    if args.json:
        Path(args.json).write_text(json.dumps(findings, indent=2))
        print(f"Saved JSON to {args.json}")
    if args.push:
        push_to_loki(findings, include_evidence=args.include_evidence)
    # Exit code 1 if anything serious was found - handy for scripts/alerts later.
    sys.exit(1 if any(f["severity"] == "high" for f in findings) else 0)


if __name__ == "__main__":
    main()
