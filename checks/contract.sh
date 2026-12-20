#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p ios/.build/contract
bridge=ios/.build/contract/check
swiftc -swift-version 5 ios/CVEIntel/Data/IntelModels.swift ios/CVEIntel/Core/Subscription.swift \
  checks/SubscriptionCheck.swift -o "$bridge"
node_binary=node
if ! command -v node >/dev/null && command -v node.exe >/dev/null; then node_binary=node.exe; fi
"$bridge" request | (cd worker && "$node_binary" checks/runtime.js --swift) | "$bridge" verify
