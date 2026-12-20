#!/bin/bash
# Run on a Mac with Xcode 16+ and an installed iOS 17+ simulator runtime.
set -euo pipefail
unset CDPATH
if [ "$#" -gt 1 ]; then
    echo "Usage: bash checks/ios.sh [SIMULATOR_UDID]" >&2
    exit 2
fi
result=${RESULT_BUNDLE_PATH:-}
if [ -n "$result" ] && [[ "$result" != /* ]]; then result="$PWD/$result"; fi
cd "$(dirname "$0")/.."
if ! command -v xcodebuild >/dev/null || ! command -v xcrun >/dev/null; then
    echo "需要 macOS 和完整的 Xcode。" >&2
    exit 1
fi
args=(-project ios/CVEIntel.xcodeproj -scheme CVEIntel -configuration Debug)
device=${1:-}
if [ -z "$device" ]; then
    device=$(/usr/bin/python3 - "${args[@]}" <<'PY'
import json, re, subprocess, sys

# Installed runtimes can be newer than the Xcode selected on a hosted runner.
destinations = subprocess.run(["xcodebuild", *sys.argv[1:], "-showdestinations"],
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
if destinations.returncode:
    sys.exit(destinations.stdout)
available = re.split(r"(?im)^\s*Ineligible destinations\b", destinations.stdout, maxsplit=1)[0]
eligible = set()
for line in available.splitlines():
    if re.search(r"\bplatform\s*:\s*iOS Simulator\b", line):
        match = re.search(r"\bid\s*:\s*([0-9A-Fa-f-]{36})\b", line)
        if match:
            eligible.add(match[1].upper())

devices = json.loads(subprocess.check_output(["xcrun", "simctl", "list", "devices", "available", "-j"]))
options = []
for runtime, models in devices["devices"].items():
    match = re.search(r"\.iOS-(\d+(?:-\d+)*)$", runtime)
    if not match or int(match[1].split("-")[0]) < 17:
        continue
    version = tuple(map(int, match[1].split("-")))
    for item in models:
        if item["udid"].upper() not in eligible or not item["isAvailable"]:
            continue
        if item.get("deviceTypeIdentifier", item["name"]).split(".")[-1].startswith("iPhone"):
            options.append((item["state"] == "Booted", version, item["name"], item["udid"]))
if not options:
    sys.exit("当前 Xcode 没有可用的 iOS 17 或更高版本 iPhone 模拟器。请检查模拟器运行时和 DEVELOPER_DIR。")
booted, version, name, udid = max(options)
print(f"{name} · iOS {'.'.join(map(str, version))}", file=sys.stderr)
print(udid)
PY
)
fi
if [ -n "$result" ]; then
    mkdir -p "$(dirname "$result")"
    args+=(-resultBundlePath "$result")
fi
echo "iOS Simulator $device"
xcodebuild "${args[@]}" -destination "platform=iOS Simulator,id=$device" \
    -destination-timeout 120 -parallel-testing-enabled NO test
