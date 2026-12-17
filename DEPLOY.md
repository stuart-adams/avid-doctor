# Deploying Avid Doctor to another Mac

Avid Doctor is a menu bar app. It only **reads** logs. It never changes anything on the Mac.

## 1. Build it (once, on any Mac with Xcode or Command Line Tools)

```
git clone https://github.com/stuart-adams/avid-doctor.git
cd avid-doctor/AvidDoctor
swift build -c release
```

Two things are produced in `.build/release/`. **Copy both, always together:**

- `AvidDoctor` (the app)
- `AvidDoctor_AvidDoctorCore.bundle` (holds the rules; the app crashes at launch without it)

The target Mac does not need Xcode. It needs macOS 13 or newer, on the same chip type (Apple Silicon or Intel) as the Mac you built on.

## 2. Copy it to the target Mac

Over SSH (Remote Login must be on), or through your management tool (Jamf etc.):

```
ssh user@target-mac "mkdir -p ~/AvidDoctor"
scp -r .build/release/AvidDoctor .build/release/AvidDoctor_AvidDoctorCore.bundle user@target-mac:~/AvidDoctor/
```

Files copied this way are not blocked by Gatekeeper. A file downloaded in a browser may be; if so, run `xattr -dr com.apple.quarantine ~/AvidDoctor` on the target.

## 3. Give it permission to see Avid's logs

macOS hides some log folders. On the target Mac (this step needs someone at the screen, or an IT-pushed profile):

**System Settings > Privacy & Security > Full Disk Access** > click **+** > add `~/AvidDoctor/AvidDoctor`.

If you skip this, the app warns in red: "I can't see Pro Tools' own log".

## 4. Run it

```
~/AvidDoctor/AvidDoctor &
```

An icon appears in the menu bar. Click it, then **Scan now** right after the problem happens.

### Start automatically at login (optional)

Save as `~/Library/LaunchAgents/com.aviddoctor.plist`, replacing `USERNAME`:

```
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.aviddoctor</string>
  <key>ProgramArguments</key><array><string>/Users/USERNAME/AvidDoctor/AvidDoctor</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
```

Then run `launchctl load ~/Library/LaunchAgents/com.aviddoctor.plist`.

## 5. Update later

Rebuild (step 1), quit the app, and copy both items over again.

## Notes

- **Grafana (optional):** set up in the app's "Grafana Cloud" section. See `GRAFANA.md`.
- **No menu bar access?** Use the script instead: `collect_avid_logs.command` zips the logs to the Desktop, and `python3 avid_doctor.py <zip>` explains them.
- **Never commit or email raw logs publicly.** They contain IP addresses, usernames and drive names.
