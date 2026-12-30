import SwiftUI
import StoreKit
import CivicCore

/// `< 2s` Apple App Clip View launched from street lamp-post QR codes or NFC tags
/// (`https://civic.nsite.example/ward/IN-KA-BLR-W148/poll/<poll_hex>`).
/// Executes an instant BIP-340 Schnorr vote via `CivicCoreBridge` with zero login wall.
public struct CivicQrAppClipView: View {
    private let wardId: String
    private let pollEventIdHex: String
    private let bridge: CivicCoreBridge?

    @State private var voteCast = false
    @State private var statusMessage = "1-tap cryptographic civic ballot — zero account signup needed."
    @State private var showFullAppOverlay = false

    public init(invocationUrl: URL) {
        let parts = invocationUrl.pathComponents
        let parsedWard = parts.count > 2 ? parts[2] : "IN-KA-BLR-W148"
        let parsedPoll = parts.count > 4 ? parts[4] : String(repeating: "ab", count: 32)
        self.wardId = parsedWard
        self.pollEventIdHex = parsedPoll
        self.bridge = try? CivicCoreBridge(
            wardId: parsedWard,
            defaultGeohash7: "tdr1v9q",
            storageQuotaMb: 64
        )
    }

    public var body: some View {
        VStack(spacing: 18) {
            Text("Ward \(wardId) Street Poll")
                .font(.title2.bold())

            Text(statusMessage)
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .padding(.horizontal)

            Button(action: submitInstantVote) {
                Text(voteCast ? "Ballot Signed on Nostr" : "Upvote Priority Drain & Road Repair")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(voteCast ? Color.green : Color.blue)
                    .foregroundColor(.white)
                    .cornerRadius(12)
            }
            .disabled(voteCast)
            .padding(.horizontal)
        }
        .padding()
        .appStoreOverlay(isPresented: $showFullAppOverlay) {
            SKOverlay.AppClipConfiguration(position: .bottom)
        }
    }

    private func submitInstantVote() {
        guard let activeBridge = bridge else {
            statusMessage = "Unable to initialize local signing enclave."
            return
        }
        Task {
            do {
                let signedJson = try await activeBridge.castColdStartPollVote(
                    pollEventIdHex: pollEventIdHex,
                    optionCode: "opt_priority_fix"
                )
                await MainActor.run {
                    voteCast = true
                    statusMessage = "Vote signed (\(signedJson.count) B)! Upgrade to track the 72h statutory SLA & earn local ad sats."
                    showFullAppOverlay = true
                }
            } catch {
                await MainActor.run {
                    statusMessage = "Vote failed: \(error.localizedDescription)"
                }
            }
        }
    }
}
