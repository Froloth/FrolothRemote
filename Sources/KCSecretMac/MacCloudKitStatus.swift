import KcSecretAppCore
import KcSecretDesign
import SwiftUI

/// Three independent CloudKit facts. None of them implies another:
/// auto-sync switch, registered device count, and the last *successful* CloudKit round-trip.
struct MacCloudKitStatusSummary: Equatable {
    let autoSyncEnabled: Bool
    let deviceCount: Int
    let lastSuccessAt: Date?
    let phase: SyncPhase

    var autoSyncText: String { autoSyncEnabled ? "자동 동기화 켜짐" : "자동 동기화 꺼짐" }
    var deviceText: String { "등록 기기 \(deviceCount)대" }

    var lastSuccessText: String {
        guard let lastSuccessAt else { return "마지막 CloudKit 성공: 미확인" }
        return "마지막 CloudKit 성공: \(lastSuccessAt.formatted(date: .abbreviated, time: .shortened))"
    }

    var failureText: String? {
        if case .failed(let message) = phase { return "최근 동기화 실패: \(message)" }
        return nil
    }

    /// Remote approvals are only expected to work when the switch is on, a device is registered and CloudKit answered once.
    var isReadyForRemoteApproval: Bool {
        autoSyncEnabled && deviceCount > 0 && lastSuccessAt != nil
    }

    var systemImage: String {
        if !autoSyncEnabled { return "icloud.slash" }
        if failureText != nil { return "exclamationmark.icloud" }
        return isReadyForRemoteApproval ? "checkmark.icloud.fill" : "icloud"
    }

    var tint: Color {
        if !autoSyncEnabled { return DesignTokens.Colors.textSecondary }
        if failureText != nil { return DesignTokens.Colors.warning }
        return isReadyForRemoteApproval ? DesignTokens.Colors.success : DesignTokens.Colors.warning
    }

    var accessibilitySummary: String {
        "\(autoSyncText), \(deviceText), \(lastSuccessText)"
    }
}

/// Compact top-bar status: three separate facts instead of one "connected" badge.
struct MacCloudKitStatusPill: View {
    let summary: MacCloudKitStatusSummary

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: summary.systemImage)
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(summary.tint)
            VStack(alignment: .leading, spacing: 0) {
                Text("\(summary.autoSyncText) · \(summary.deviceText)")
                    .font(DesignTokens.Typography.caption.weight(.medium))
                Text(summary.lastSuccessText)
                    .font(DesignTokens.Typography.caption2)
                    .monospacedDigit()
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
        .padding(.horizontal, DesignTokens.Spacing.rowGap)
        .padding(.vertical, DesignTokens.Spacing.xs)
        .background(
            DesignTokens.Colors.surface,
            in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(summary.tint.opacity(0.5), lineWidth: DesignTokens.Border.width)
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(summary.accessibilitySummary)
    }
}
