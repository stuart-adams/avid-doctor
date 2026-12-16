# Sending findings to Grafana Cloud

Findings go to **Loki** (Grafana Cloud's log database). Free tier is enough for this.

## 1. Get three things from Grafana Cloud
(Menu names move around; if one is missing, search the Grafana docs for "Loki push" / "access policies".)
1. **Loki URL**: your stack's *Loki* details page, looks like `https://logs-prod-012.grafana.net`
2. **User ID**: a number, shown on the same Loki page
3. **Token**: create an *Access Policy* with scope `logs:write`, then add a token to it. Starts with `glc_`.

## 2. Quick test with Python (no app build needed)
```bash
export GRAFANA_LOKI_URL="https://logs-prod-012.grafana.net"
export GRAFANA_LOKI_USER="123456"
export GRAFANA_LOKI_TOKEN="glc_..."

python3 avid_doctor.py --push-test                 # sends one test ping
python3 avid_doctor.py bundle.zip --push           # analyze a zip and send findings
```

## 3. In the Mac app
Click the menu bar icon, open **Grafana Cloud**, fill in the three values, **Save**, then **Send test**.
The token is stored in the macOS Keychain, not in a file. Tick *Send automatically after each scan* once the test works.

## 4. See it in Grafana (Explore -> your Loki data source -> Code mode)
```logql
{app="avid_doctor"}                                          # everything
{app="avid_doctor", severity="high"}                         # only serious findings
sum by (finding_id) (count_over_time({app="avid_doctor", finding_id!="scan_complete"}[24h]))   # what's happening most
sum by (host) (count_over_time({app="avid_doctor", finding_id="ave_stopped"}[24h]))            # which Macs keep crashing
```
**Alert idea:** `count_over_time({app="avid_doctor", finding_id="ave_stopped"}[1h]) > 2`
(video engine crashed 3+ times in an hour on any Mac).

## What is sent
- Per finding: its ID, severity, title, a one-line "what", this Mac's hostname, and a timestamp.
- Per scan: a `scan_complete` line with counts, so "scan ran, all clear" is distinguishable from "no scan ran".
- **Not sent by default:** log snippets (they can contain file paths and usernames).
  Turn on with *Include log snippets* in the app, or `--include-evidence` in Python.

## Heads-up
- The Mac must be able to reach `*.grafana.net` over HTTPS. If IT's firewall blocks it, `--push-test` will say so.
- Treat the token like a password. Don't commit it. Rotate it in Grafana if it leaks.
