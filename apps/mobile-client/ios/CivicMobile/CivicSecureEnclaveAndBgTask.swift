import BackgroundTasks
import CryptoKit
import Foundation
import Network
import Security
import UIKit
import CivicCore

/// Hardware-bound Apple Secure Enclave P-256 wrapping helper protecting local vault unlocks.
public enum SecureEnclaveKeyProtector {
    private static let enclaveTag = "org.nostrcivic.v2.enclave.p256".data(using: .utf8)!

    public static func ensureEnclavePrivateKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        if SecureEnclave.isAvailable {
            return try SecureEnclave.P256.KeyAgreement.PrivateKey()
        }
        throw NSError(
            domain: "CivicSecureEnclave",
            code: -1,
            userInfo: [NSLocalizedDescriptionKey: "Secure Enclave unavailable on simulator"]
        )
    }

    public static func sealForDeviceEnclave(
        plaintext: Data,
        recipientPublicKey: P256.KeyAgreement.PublicKey
    ) throws -> (ephemeralPublicKeyRaw: Data, combinedCiphertext: Data) {
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipientPublicKey)
        let symKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: enclaveTag,
            sharedInfo: Data("CIVICv2-IOS-SE-WRAP".utf8),
            outputByteCount: 32
        )
        let sealed = try ChaChaPoly.seal(plaintext, using: symKey)
        return (ephemeral.publicKey.rawRepresentation, sealed.combined)
    }
}

/// Manages overnight iOS `BGProcessingTask` windows (`requiresExternalPower = true`,
/// `requiresNetworkConnectivity = true`) so iPhones run `NIP-77` Negentropy ward cache
/// reconciliation and `NIP-85` Relatr graph jobs while plugged in overnight without
/// violating iOS background execution budgets.
public final class CivicOvernightBgTaskManager {
    public static let taskIdentifier = "org.nostrcivic.mobile.overnight-relay"
    private let bridge: CivicCoreBridge
    private let pathMonitor = NWPathMonitor()
    private var latestRadioMode: String = "wifi"

    public init(bridge: CivicCoreBridge) {
        self.bridge = bridge
        UIDevice.current.isBatteryMonitoringEnabled = true
        pathMonitor.pathUpdateHandler = { [weak self] path in
            if path.status != .satisfied {
                self?.latestRadioMode = "offline"
            } else if path.isExpensive {
                self?.latestRadioMode = "cellular"
            } else {
                self?.latestRadioMode = "wifi"
            }
        }
        pathMonitor.start(queue: DispatchQueue.global(qos: .utility))
    }

    public func registerBackgroundTask() {
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: Self.taskIdentifier,
            using: nil
        ) { [weak self] task in
            guard let processingTask = task as? BGProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            self?.handleOvernightTask(processingTask)
        }
    }

    public func scheduleNextOvernightRun() throws {
        let req = BGProcessingTaskRequest(identifier: Self.taskIdentifier)
        req.requiresExternalPower = true
        req.requiresNetworkConnectivity = true
        try BGTaskScheduler.shared.submit(req)
    }

    private func handleOvernightTask(_ task: BGProcessingTask) {
        let workTask = Task {
            do {
                let outcome = try await sampleAndTickGovernor()
                try? scheduleNextOvernightRun()
                task.setTaskCompleted(success: !outcome.pausedByGovernor)
            } catch {
                task.setTaskCompleted(success: false)
            }
        }

        task.expirationHandler = {
            workTask.cancel()
        }
    }

    public func sampleAndTickGovernor() async throws -> SwarmTickOutcomeDto {
        let rawBatt = UIDevice.current.batteryLevel
        let batteryPct = rawBatt < 0 ? UInt8(80) : UInt8(min(100, max(0, Int(rawBatt * 100))))
        let state = UIDevice.current.batteryState
        let isCharging = (state == .charging || state == .full)

        // Map iOS ProcessInfo.ThermalState into tenths of degrees Celsius for the 38.0 C governor cutoff
        let thermalTenthsC: UInt16
        switch ProcessInfo.processInfo.thermalState {
        case .nominal:
            thermalTenthsC = 335 // 33.5 C
        case .fair:
            thermalTenthsC = 360 // 36.0 C
        case .serious:
            thermalTenthsC = 385 // 38.5 C -> trips >= 38.0 C governor thermal latch!
        case .critical:
            thermalTenthsC = 415 // 41.5 C
        @unknown default:
            thermalTenthsC = 370
        }

        let residentBytes = ProcessInfo.processInfo.physicalMemory / 32
        let ramUsedMb = UInt32(min(512, max(32, residentBytes / (1024 * 1024))))

        return try await bridge.tickOvernightGovernor(
            batteryPct: batteryPct,
            isCharging: isCharging,
            thermalTenthsC: thermalTenthsC,
            ramUsedMb: ramUsedMb,
            storageUsedMb: 128,
            radioLinkMode: latestRadioMode
        )
    }
}
