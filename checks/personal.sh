#!/bin/bash
# Install a local, non-APNs build on a paired development iPhone.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ "$#" -ne 3 ]; then
    echo 'Usage: bash checks/personal.sh TEAM_ID DEVICE_ID BUNDLE_ID' >&2
    exit 2
fi
team=$1
device=$2
bundle=$3
work="$PWD/ios/.build/personal"
project="$work/CVEIntel.xcodeproj"
mkdir -p "$project/xcshareddata/xcschemes"
cp ios/CVEIntel.xcodeproj/xcshareddata/xcschemes/CVEIntel.xcscheme "$project/xcshareddata/xcschemes/"
for folder in CVEIntel CVEIntelTests DeviceTests; do
    if [ ! -L "$work/$folder" ]; then ln -s "../../$folder" "$work/$folder"; fi
done
# Xcode also consults the project capability, even with an empty entitlements path.
sed '/com.apple.Push = {/,/};/d; /CODE_SIGN_ENTITLEMENTS =/d' \
    ios/CVEIntel.xcodeproj/project.pbxproj > "$project/project.pbxproj"
xcodebuild -project "$project" -scheme CVEIntel -configuration Release \
    -destination "platform=iOS,id=$device" -destination-timeout 45 \
    -derivedDataPath "$work/DerivedData" -allowProvisioningUpdates -allowProvisioningDeviceRegistration \
    DEVELOPMENT_TEAM="$team" CODE_SIGN_STYLE=Automatic PRODUCT_BUNDLE_IDENTIFIER="$bundle" \
    SWIFT_ACTIVE_COMPILATION_CONDITIONS=PERSONAL_TEAM build
app="$work/DerivedData/Build/Products/Release-iphoneos/CVEIntel.app"
codesign --verify --strict "$app"
xcrun devicectl device install app --device "$device" "$app" --timeout 120
xcrun devicectl device info apps --device "$device" --bundle-id "$bundle" --timeout 30
