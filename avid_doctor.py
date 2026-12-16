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
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_BYTES = 20_000_000                            # never read more than 20 MB per file
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
MIN_READ_MB_S = 150                               # video read speed below this is "slow"


# ----------------------------------------------------------------- loading
def load_bundle(path):
    """Read every file into a dict: {file name: text}. Zips are read in memory,
    never extracted, because logs come from other machines."""
    p = Path(path)
    bundle = {}
    if p.is_file() and zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                if not info.is_dir():
                    with z.open(info) as f:
                        bundle[info.filename] = f.read(MAX_BYTES).decode("utf-8", "replace")
    elif p.is_dir():
        for f in p.rglob("*"):
            if f.is_file():
                with open(f, "rb") as fh:
                    bundle[str(f.relative_to(p))] = fh.read(MAX_BYTES).decode("utf-8", "replace")
    else:
        sys.exit(f"Can't read '{path}' - give me the zip or the folder.")
    return bundle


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


def print_report(findings, file_count):
    print(f"\nScanned {file_count} files.\n")
    if not findings:
        print("No known problem pattern found.")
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
    ap.add_argument("source", help="zip from collect_avid_logs.command, or an unzipped folder")
    ap.add_argument("--json", metavar="FILE", help="also write findings to this JSON file")
    ap.add_argument("--rules", default=str(HERE / "rules.json"), help="path to rules.json")
    args = ap.parse_args()

    bundle = load_bundle(args.source)
    rules = json.loads(Path(args.rules).read_text())["rules"]
    findings = diagnose(bundle, rules)
    print_report(findings, len(bundle))

    if args.json:
        Path(args.json).write_text(json.dumps(findings, indent=2))
        print(f"Saved JSON to {args.json}")
    # Exit code 1 if anything serious was found - handy for scripts/alerts later.
    sys.exit(1 if any(f["severity"] == "high" for f in findings) else 0)


if __name__ == "__main__":
    main()
