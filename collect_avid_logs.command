#!/bin/bash
# collect_avid_logs.command
# Gathers everything needed to diagnose Avid Video Engine error -22004
# and zips it to the Desktop.
#
# Run:   bash collect_avid_logs.command
# Better: bash collect_avid_logs.command "/path/to/the/video.mov"
#         (the optional path lets us check if the video sits on slow/network storage)
#
# NOTE: no "set -e" on purpose. Many commands below fail harmlessly on some
# Macs (a folder doesn't exist, a tool isn't installed) and we want to keep going.

VIDEO_PATH="$1"                                   # optional 1st argument
STAMP=$(date +%Y%m%d_%H%M%S)                      # e.g. 20261216_143000
WORK="$HOME/Desktop/Avid_Logs_$STAMP"             # temp folder we build up
mkdir -p "$WORK/logs" "$WORK/crashes"

# ---------------------------------------------------------------- 1. Avid logs
# Real logs are BIG (Pro Tools session traces ~5 MB, Avid Link logs ~10 MB each), so:
#   - take only the newest few of each kind
#   - for files over 3.5 MB keep the first 50 KB (version info) + the last 3 MB (the recent events)
#   - keep each file's ORIGINAL date (touch -r), which --mark-resolved relies on
#   - write paths_found.txt so we learn where this Mac really keeps them
copy_trimmed() {            # $1 = source file, $2 = destination folder inside the zip
  local src="$1" dst="$2" name size
  name=$(basename "$src")
  mkdir -p "$dst"
  grep -qxF "$src" "$WORK/paths_found.txt" 2>/dev/null && return   # already copied via another search
  size=$(wc -c < "$src" 2>/dev/null | tr -d ' ')
  if [ "${size:-0}" -gt 3500000 ]; then
    { head -c 50000 "$src"; printf '\n[... middle of large file removed by collector ...]\n'; tail -c 3000000 "$src"; } > "$dst/$name" 2>/dev/null
  else
    cp "$src" "$dst/$name" 2>/dev/null
  fi
  touch -r "$src" "$dst/$name" 2>/dev/null
  echo "$src" >> "$WORK/paths_found.txt"
}

newest() {                  # $1 = how many, rest = find arguments. Prints newest files first.
  local n="$1"; shift
  find "$@" -type f -print0 2>/dev/null | xargs -0 ls -t 2>/dev/null | head -"$n"
}

ROOTS=("$HOME/Library/Logs" "$HOME/Library/Application Support/Avid" "/Library/Logs" "/Library/Application Support/Avid")

# Pro Tools session traces:  Pro_Tools_2026_07_28_08_32_58.txt
newest 12 "${ROOTS[@]}" -maxdepth 6 -name 'Pro_Tools_20*.txt' | while IFS= read -r f; do
  copy_trimmed "$f" "$WORK/logs/pro_tools_traces"; done

# Avid Link / Application Manager logs:  16_Dec_2026_14-41-34.log
newest 6 "${ROOTS[@]}" -maxdepth 6 -name '*_20[0-9][0-9]_[0-9][0-9]-[0-9][0-9]-[0-9][0-9].log' | while IFS= read -r f; do
  copy_trimmed "$f" "$WORK/logs/avid_link"; done

# Anything else in the standard Avid log folders (newest 30)
newest 30 "$HOME/Library/Logs/Avid" "/Library/Logs/Avid" | while IFS= read -r f; do
  copy_trimmed "$f" "$WORK/logs/other_Avid"; done

# ---------------------------------------------------------------- 2. Crash reports
# Copy any crash report whose filename mentions Avid / Pro Tools / AVE / VideoEngine.
for DIR in "$HOME/Library/Logs/DiagnosticReports" "/Library/Logs/DiagnosticReports"; do
  find "$DIR" -type f \( -iname "*avid*" -o -iname "*pro*tools*" \
       -o -iname "*AVE*" -o -iname "*VideoEngine*" \) \
       -exec cp -p {} "$WORK/crashes/" \; 2>/dev/null
done

# ---------------------------------------------------------------- 3. File discovery
# We haven't confirmed where THIS Pro Tools version writes Video Engine logs,
# so list every Avid-related file that looks video/engine/log related.
# Read file_inventory.txt afterwards to find the real paths, then update this script.
{
  echo "== Avid files with video/engine/log in the name (newest first) =="
  find "$HOME/Library" /Library -ipath "*avid*" \
       \( -iname "*video*" -o -iname "*engine*" -o -iname "*.log" \) \
       -type f -exec ls -lT {} \; 2>/dev/null | sort -k6,8 -r | head -200
} > "$WORK/file_inventory.txt"

# ---------------------------------------------------------------- 4. Unified log (last hour)
# macOS "unified log" holds system-level events (driver, security agent, sandbox)
# that never reach Avid's own logs. Run this soon after the error happens!
log show --last 1h --style compact --predicate \
  'process CONTAINS[c] "Avid" OR process CONTAINS[c] "Pro Tools" OR process CONTAINS[c] "VideoEngine" OR eventMessage CONTAINS[c] "Avid"' \
  > "$WORK/unified_log_avid_1h.txt" 2>&1

# Same window, but only security / endpoint tools, to see if they touch media files.
log show --last 1h --style compact --predicate \
  'process CONTAINS[c] "sentinel" OR process CONTAINS[c] "falcon" OR process CONTAINS[c] "endpoint" OR process CONTAINS[c] "defender" OR process CONTAINS[c] "jamf"' \
  > "$WORK/unified_log_security_1h.txt" 2>&1

# ---------------------------------------------------------------- 5. System info
INFO="$WORK/System_Info.txt"
{
  echo "=== Collected: $(date) ==="
  echo; echo "=== macOS ===";            sw_vers
  echo; echo "=== Hardware ===";         system_profiler SPHardwareDataType
  echo; echo "=== GPU / Displays ===";   system_profiler SPDisplaysDataType
  echo; echo "=== Pro Tools version ==="
  for APP in /Applications/Pro\ Tools*.app; do
    echo "$APP: $(mdls -name kMDItemVersion -raw "$APP" 2>/dev/null)"
  done
  echo; echo "=== Disk space ===";       df -h
  echo; echo "=== Mounted volumes (look for smbfs / nfs / afpfs = network) ==="; mount
  echo; echo "=== Top CPU right now ==="; top -l 1 -o cpu -n 10 -stats pid,command,cpu,mem
  echo; echo "=== Recent installs/updates (did IT's update land here?) ==="
  system_profiler SPInstallHistoryDataType 2>/dev/null | tail -150
  echo; echo "=== System/driver extensions ==="; systemextensionsctl list 2>&1
  echo; echo "=== Security / management tools running ==="
  ps aux | grep -iE "sentinel|crowdstrike|falcon|defender|carbonblack|cylance|sophos|jamf|zscaler|cisco|mdatp|endpoint" | grep -v grep
} > "$INFO" 2>&1

# ---------------------------------------------------------------- 6. Video file check (optional)
if [ -n "$VIDEO_PATH" ]; then
  {
    echo "=== Video file: $VIDEO_PATH ==="
    ls -lO "$VIDEO_PATH"                 # size + flags
    echo; echo "--- Which volume is it on? (a server-style path means network storage) ---"
    df -h "$VIDEO_PATH"; mount | grep "$(df "$VIDEO_PATH" | tail -1 | awk '{print $1}')"
    echo; echo "--- Codec / frame rate (heavy codecs like ProRes 4444 or H.264 strain the engine) ---"
    mdls -name kMDItemCodecs -name kMDItemDurationSeconds -name kMDItemPixelHeight \
         -name kMDItemPixelWidth "$VIDEO_PATH"
    echo; echo "--- Quick read-speed test (reads up to 500 MB) ---"
    dd if="$VIDEO_PATH" of=/dev/null bs=1m count=500 2>&1
  } >> "$INFO" 2>&1
fi

# ---------------------------------------------------------------- 7. Zip and tidy up
cd "$HOME/Desktop" && zip -rq "Avid_Logs_$STAMP.zip" "Avid_Logs_$STAMP" && rm -rf "$WORK"
echo "Done: $HOME/Desktop/Avid_Logs_$STAMP.zip"
