# Avid Doctor (menu bar app)

Reads Avid / Pro Tools logs on this Mac and explains the problem in plain language.

## Build and run (on a Mac, macOS 13+, needs Xcode or Command Line Tools)
    cd AvidDoctor
    swift test          # checks the rules engine
    swift run           # icon appears in the menu bar -> click -> "Scan now"

## Where things live
- `Sources/AvidDoctorCore/Engine.swift`    rules engine (Swift port of ../avid_doctor.py)
- `Sources/AvidDoctorCore/Collector.swift` gathers logs live (same data as collect_avid_logs.command)
- `Sources/AvidDoctor/`                    the menu bar UI
- `../rules.json`                          the problem rules (shared with the Python version, via a symlink)

## Status
Not yet compiled by its author (no Swift toolchain was available). First build may need small fixes.
Rules are unconfirmed guesses until checked against real logs from the affected Mac.
