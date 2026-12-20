import Foundation

// Uses the real app's serializers. All values are disposable fixtures.
@main struct SubscriptionCheck {
    enum CheckError: Error { case request, payload, sample }

    static func main() throws {
        if CommandLine.arguments.last == "request" {
            let fixture = Subscription(
                enabled: true, deviceToken: String(repeating: "aa", count: 32),
                cnas: ["example", "Example"], minimumScore: 4,
                rules: [
                    .init(cna: "example", minimumScore: 7, kevOnly: false, muted: false),
                    .init(cna: "Example", minimumScore: 9, kevOnly: true, muted: true)
                ]
            )
            let request = try fixture.request(origin: "https://worker.example", secret: UUID().uuidString)
            guard let data = request.httpBody,
                  let address = request.url?.absoluteString,
                  let method = request.httpMethod, let headers = request.allHTTPHeaderFields else { throw CheckError.request }
            let json: [String: Any] = [
                "url": address, "method": method, "headers": headers, "body": try JSONSerialization.jsonObject(with: data)
            ]
            FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: json))
            return
        }
        let sample = try Data(contentsOf: URL(fileURLWithPath: "examples/CVE-2024-3094.apns"))
        guard let example = try JSONSerialization.jsonObject(with: sample) as? [String: Any],
              PushNotice(example, date: Date())?.id == "CVE-2024-3094" else { throw CheckError.sample }
        var event: PushNotice?
        while let line = readLine() {
            guard line.hasPrefix("CVEINTEL_RESULT=") else { continue }
            let data = Data(line.dropFirst("CVEINTEL_RESULT=".count).utf8)
            if let payload = try JSONSerialization.jsonObject(with: data) as? [String: Any] {
                event = PushNotice(payload, date: Date())
            }
        }
        guard let event, event.id == "CVE-2026-12345", event.cna == "example",
              event.severity == "HIGH", event.summary == "Runtime check" else { throw CheckError.payload }
        print("Swift subscription → workerd → mocked APNs → Swift route and simulator sample passed")
    }
}
