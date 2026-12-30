import Foundation
import CivicCore

/// iOS / Apple App Clip actor wrapping UniFFI `CivicFfiHandle` for Secure Enclave +
/// `BGProcessingTask` overnight micro-relay ticks and `< 2s` QR civic voting.
public actor CivicCoreBridge {
    private let handle: CivicFfiHandle

    public init(wardId: String, defaultGeohash7: String, storageQuotaMb: UInt32 = 512) throws {
        self.handle = try CivicFfiHandle(
            wardId: wardId,
            defaultGeohash7: defaultGeohash7,
            storageQuotaMb: storageQuotaMb
        )
    }

    public func castColdStartPollVote(pollEventIdHex: String, optionCode: String) throws -> String {
        let nowUtc = Int64(Date().timeIntervalSince1970)
        return try handle.castInstantColdstartPollVote(
            pollEventIdHex: pollEventIdHex,
            optionCode: optionCode,
            nowUtc: nowUtc
        )
    }

    public func provisionVault(primaryPin: String, duressPin: String) throws -> String {
        return try handle.provisionCitizenVault(primaryPin: primaryPin, duressPin: duressPin)
    }

    public func unlockWithPin(pin: String, vaultDirectory: URL?) throws -> UnlockStatusDto {
        return try handle.unlockWithPin(pin: pin, storageDirPath: vaultDirectory?.path)
    }

    public func tickOvernightGovernor(
        batteryPct: UInt8,
        isCharging: Bool,
        thermalTenthsC: UInt16,
        ramUsedMb: UInt32,
        storageUsedMb: UInt32,
        radioLinkMode: String
    ) throws -> SwarmTickOutcomeDto {
        let nowUtc = Int64(Date().timeIntervalSince1970)
        return try handle.tickHardwareGovernor(
            batteryPct: batteryPct,
            isCharging: isCharging,
            thermalCelsiusTenths: thermalTenthsC,
            swarmRamUsedMb: ramUsedMb,
            storageUsedMb: storageUsedMb,
            radioLinkMode: radioLinkMode,
            nowUtc: nowUtc
        )
    }

    public func dispatchJsonRpc(_ commandJson: String) throws -> String {
        return try handle.dispatchJsonRpc(commandJson: commandJson)
    }
}
