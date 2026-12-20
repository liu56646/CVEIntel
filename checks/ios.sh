#!/bin/bash
# Run on a Mac with Xcode 16+ and an installed iOS 17+ simulator runtime.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v xcodebuild >/dev/null || ! command -v xcrun >/dev/null; then
    echo "需要 macOS 和完整的 Xcode。" >&2
    exit 1
fi
if [ "$#" -gt 0 ]; then
    device="$1"
else
    device=$(xcrun simctl list devices available -j | /usr/bin/python3 -c '
import json, re, sys
options = []
for runtime, devices in json.load(sys.stdin)["devices"].items():
    version = re.search(r"\.iOS-(\d+)-(\d+)", runtime)
    if not version or int(version[1]) < 17:
        continue
    for item in devices:
        if item["name"].startswith("iPhone") and item["isAvailable"]:
            options.append((item["state"] == "Booted", int(version[1]), int(version[2]), item["udid"]))
if not options:
    sys.exit("请先安装 iOS 17 或更高版本的 iPhone 模拟器。")
print(max(options)[-1])
')
fi
echo "iOS Simulator $device"
xcodebuild -project ios/CVEIntel.xcodeproj -scheme CVEIntel -configuration Debug \
    -destination "platform=iOS Simulator,id=$device" -parallel-testing-enabled NO test
