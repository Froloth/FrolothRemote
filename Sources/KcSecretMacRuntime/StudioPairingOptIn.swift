#if os(macOS)
import Foundation
import KcSecretCrypto
import KcSecretProtocol

enum StudioPairingOptIn {
    static let subject = "design-studio-window"
    static let operation = "enable_pairing_approvals"
    static let summary = "Design Studio · 이 Mac의 원격 페어링 요청 받기 켜기 · 이 승인 기기로 고정 · 기기 등록마다 6자리 확인 필요"

    static func permits(_ request: IPCRequestEnvelope) -> Bool {
        switch request.method {
        case .authorizeAction:
            guard let action = request.authorizeAction, valid(action.parametersDigest) else { return false }
            let expected = IPCAuthorizeActionRequest(
                kind: .agentTool, subject: subject, operation: operation, summary: summary,
                parametersDigest: action.parametersDigest, onBehalfOf: "Design Studio",
                requestedTTLSeconds: 120, requestedMaxUses: 1, risk: "strict",
                allowRemoteUnlock: true, preferRemoteUnlock: true
            )
            return request == IPCRequestEnvelope(id: request.id, method: .authorizeAction, authorizeAction: expected)
        case .consumeAction:
            guard let action = request.consumeAction, let digest = action.parametersDigest, valid(digest) else { return false }
            let expected = IPCConsumeActionRequest(
                leaseId: action.leaseId, kind: .agentTool, subject: subject, operation: operation, parametersDigest: digest
            )
            return request == IPCRequestEnvelope(id: request.id, method: .consumeAction, consumeAction: expected)
        default: return false
        }
    }

    private static func valid(_ digest: String) -> Bool {
        digest.utf8.count == 64 && digest.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

extension DesignStudioApproverPin {
    init(_ device: DeviceKeyDescriptor) {
        self.init(deviceID: device.deviceID, keySHA256: DaemonService.keySHA256(device.publicKeyX963))
    }
}
#endif
