# Avid Doctor

Finds Avid / Pro Tools logs on a Mac and explains the problem in plain language
(built for Avid Video Engine error -22004). Optionally pushes findings to Grafana Cloud.

| Piece | What it is |
|---|---|
| `collect_avid_logs.command` | Zips Avid logs, crash reports, system info and recent unified log to the Desktop |
| `avid_doctor.py` | Python analyzer: zip/folder in, plain-language diagnosis out. `--push` sends to Grafana |
| `rules.json` | The known problems, in plain English. Shared by the Python and Swift versions |
| `AvidDoctor/` | Swift menu bar app (live scan, Grafana settings). See its README |
| `GRAFANA.md` | Grafana Cloud setup, queries and alert ideas |

## Quick start
    bash collect_avid_logs.command "/path/to/video.mov"   # on the affected Mac
    python3 avid_doctor.py ~/Desktop/Avid_Logs_*.zip

## Status
Rules are unconfirmed guesses until checked against real logs from the affected Mac.
The Swift app has not been compiled yet.
