#!/bin/bash
# Build an unsigned device IPA for local signing. No Apple credentials needed.
set -euo pipefail
unset CDPATH
if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
    echo "Usage: bash checks/ipa.sh OUTPUT_DIRECTORY" >&2
    exit 2
fi
if ! command -v xcodebuild >/dev/null || ! command -v xcrun >/dev/null; then
    echo "需要 macOS 和完整的 Xcode。" >&2
    exit 1
fi
mkdir -p "$1"
out=$(cd "$1" && pwd -P)
tmp=$(cd "${TMPDIR:-/tmp}" && pwd -P)
cd "$(dirname "$0")/.."
work=$(mktemp -d "$tmp/CVEIntel.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

xcodebuild -project ios/CVEIntel.xcodeproj -scheme CVEIntel -configuration Release \
    -sdk iphoneos -destination 'generic/platform=iOS' -derivedDataPath "$work/DerivedData" \
    CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build

cd "$work"
app=Payload/CVEIntel.app
ipa=CVEIntel-unsigned.ipa
mkdir Payload
ditto DerivedData/Build/Products/Release-iphoneos/CVEIntel.app "$app"
test -x "$app/CVEIntel"
xcrun lipo "$app/CVEIntel" -verify_arch arm64
if codesign --display "$app" >/dev/null 2>&1; then
    echo "构建产物包含签名，已停止打包。" >&2
    exit 1
fi
ditto -c -k --norsrc --keepParent Payload "$ipa"
/usr/bin/python3 - "$ipa" <<'PY'
import plistlib, sys, zipfile

root = "Payload/CVEIntel.app/"
with zipfile.ZipFile(sys.argv[1]) as archive:
    if archive.testzip() is not None:
        sys.exit("IPA 校验失败。")
    for path in archive.namelist():
        if path != "Payload/" and not path.startswith(root):
            sys.exit("IPA 中存在应用包以外的文件。")
        if "_CodeSignature" in path.split("/") or path.lower().endswith((".mobileprovision", ".p8", ".entitlements")):
            sys.exit("IPA 中存在签名、描述文件或敏感文件。")
    info = plistlib.loads(archive.read(root + "Info.plist"))
    if (info.get("CFBundleSupportedPlatforms") != ["iPhoneOS"] or
            info.get("CFBundleExecutable") != "CVEIntel" or info.get("CFBundlePackageType") != "APPL"):
        sys.exit("IPA 必须为 CVEIntel 真机应用。")
    for file in ("CVEIntel", "Assets.car", "PrivacyInfo.xcprivacy"):
        if not archive.getinfo(root + file).file_size:
            sys.exit(f"应用文件为空：{file}")
PY
shasum -a 256 "$ipa" > SHA256SUMS.txt
cp "$ipa" SHA256SUMS.txt "$out/"
cd "$out"
shasum -a 256 -c SHA256SUMS.txt
