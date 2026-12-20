// swift-tools-version: 5.9
import PackageDescription

// The UI and persistence tests run through the Xcode scheme.
let package = Package(
    name: "CVEIntelCore",
    platforms: [.macOS(.v14), .iOS(.v17)],
    targets: [
        .target(name: "CVEIntel", path: "CVEIntel",
                exclude: ["App", "UI", "Assets.xcassets", "CVEIntel.entitlements", "PrivacyInfo.xcprivacy"],
                sources: ["Core", "Data"]),
        .testTarget(name: "CVEIntelTests", dependencies: ["CVEIntel"], path: "CVEIntelTests")
    ]
)
