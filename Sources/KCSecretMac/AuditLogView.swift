import KcSecretDesign
import KcSecretMacRuntime
import KcSecretProtocol
import SwiftUI

// MARK: - Tab 1: 활동 기록

/// Segment titles describe exactly which outcomes each filter includes.
private enum AuditFilterKind: String, CaseIterable, Identifiable {
    case all
    case completedOrChanged
    case blockedOrFailed

    var id: String { rawValue }

    var title: String {
        switch self {
        case .all: return "전체"
        case .completedOrChanged: return "완료 · 변경"
        case .blockedOrFailed: return "차단 · 실패"
        }
    }

    var detail: String {
        switch self {
        case .all: return "모든 결과"
        case .completedOrChanged: return "승인됨 · 저장됨 · 복사됨 · 삭제됨"
        case .blockedOrFailed: return "거절됨 · 시간 초과 · 인증 불가 · 항목 없음 · 만료됨"
        }
    }

    func matches(_ entry: AuditEntry) -> Bool {
        switch self {
        case .all:
            return true
        case .completedOrChanged:
            switch entry.outcome {
            case .approved, .saved, .copied, .deleted: return true
            case .denied, .timedOut, .unavailable, .missing, .expired: return false
            }
        case .blockedOrFailed:
            switch entry.outcome {
            case .denied, .timedOut, .unavailable, .missing, .expired: return true
            case .approved, .saved, .copied, .deleted: return false
            }
        }
    }
}

struct AuditLogTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var filter: AuditFilterKind = .all

    private var visibleEntries: [AuditEntry] {
        model.auditEntries.filter { filter.matches($0) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("최근 활동 기록 (최대 100건)")
                        .font(.title3.bold())
                    Text("\(filter.detail) · 표시 \(visibleEntries.count)건 / 불러온 \(model.auditEntries.count)건")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Picker("기록 필터", selection: $filter) {
                    ForEach(AuditFilterKind.allCases) { item in
                        Text(item.title).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(maxWidth: 280)

                Spacer()

                Button {
                    model.refresh()
                } label: {
                    Label("새로고침", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 18)
            .padding(.top, 14)

            if model.auditEntries.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Image(systemName: "list.bullet.rectangle")
                        .font(DesignTokens.Typography.display)
                        .foregroundStyle(.secondary)
                    Text("기록된 활동이 없습니다")
                        .font(.headline)
                    Text("시크릿 저장, 복사, 원격 승인 내역이 실제 값 없이 안전하게 기록됩니다.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else if visibleEntries.isEmpty {
                VStack(spacing: 10) {
                    Spacer()
                    Text("선택한 필터에 해당하는 기록이 없습니다")
                        .font(.headline)
                    Button("전체 기록 보기") { filter = .all }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                List(visibleEntries) { entry in
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: Self.outcomeIcon(entry.outcome))
                            .font(.body)
                            .foregroundStyle(Self.outcomeTint(entry.outcome))
                            .frame(width: 22)
                            .padding(.top, 2)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(Self.actionLabel(entry.action))
                                    .font(.callout.weight(.semibold))
                                if !entry.keys.isEmpty {
                                    Text(entry.keys.joined(separator: ", "))
                                        .font(.caption.monospaced())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1)
                                        .background(Color.secondary.opacity(0.12), in: Capsule())
                                }
                                Text(Self.outcomeLabel(entry.outcome))
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(Self.outcomeTint(entry.outcome))
                            }

                            HStack(spacing: 6) {
                                Text("요청 앱: \(entry.callerProcess)")
                                if let method = entry.authMethod {
                                    Text("· \(Self.authMethodLabel(method))")
                                }
                                if let dev = entry.deviceName, !dev.isEmpty {
                                    Text("· \(dev)")
                                }
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)

                            if let cmd = entry.commandSummary, !cmd.isEmpty {
                                ExpandableDetailRow(
                                    label: "명령",
                                    text: cmd.replacingOccurrences(of: "\n", with: " ")
                                )
                            }
                        }

                        Spacer()

                        Text(entry.timestamp.formatted(date: .abbreviated, time: .shortened))
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                    .padding(.vertical, 3)
                }
            }
        }
    }

    static func actionLabel(_ action: String) -> String {
        switch action {
        case "run_with_broker": return "명령 실행"
        case "vault_save": return "항목 저장"
        case "vault_update": return "항목 수정"
        case "vault_delete": return "항목 삭제"
        case "clipboard_copy": return "클립보드 복사"
        case "request_secret_entry": return "원격 시크릿 입력"
        case "issue_lease": return "임대 발급"
        case "revoke_lease": return "임대 폐기"
        case "delegate_lease": return "임대 위임"
        case "http_with_lease": return "임대 HTTP 요청"
        case "exec_with_lease": return "임대 명령 실행"
        case "create_sealed_drop": return "1회 공유 봉투"
        case "web_login": return "웹 로그인"
        case "web_request": return "웹 요청"
        default: return action
        }
    }

    private static func outcomeLabel(_ outcome: AuditOutcome) -> String {
        switch outcome {
        case .approved: return "승인됨"
        case .denied: return "거절됨"
        case .timedOut: return "시간 초과"
        case .unavailable: return "인증 불가"
        case .missing: return "항목 없음"
        case .expired: return "만료됨"
        case .saved: return "저장됨"
        case .copied: return "복사됨"
        case .deleted: return "삭제됨"
        }
    }

    private static func outcomeIcon(_ outcome: AuditOutcome) -> String {
        switch outcome {
        case .approved, .saved: return "checkmark.circle.fill"
        case .copied: return "doc.on.doc.fill"
        case .deleted: return "trash.circle.fill"
        case .denied: return "xmark.circle.fill"
        case .timedOut, .expired: return "clock.badge.exclamationmark"
        case .unavailable, .missing: return "exclamationmark.triangle.fill"
        }
    }

    private static func outcomeTint(_ outcome: AuditOutcome) -> Color {
        switch outcome {
        case .approved, .saved, .copied: return .green
        case .deleted: return .secondary
        case .denied: return .red
        case .timedOut, .unavailable, .missing, .expired: return .orange
        }
    }

    private static func authMethodLabel(_ method: ApprovalAuthMethod) -> String {
        switch method {
        case .localBiometrics: return "Touch ID"
        case .localPasscode: return "Mac 암호"
        case .remoteIOSDeviceKey: return "iPhone Face ID"
        case .remoteWatchDeviceKey: return "Apple Watch"
        case .remoteMacDeviceKey: return "원격 Mac"
        case .remotePasskey: return "패스키"
        case .remoteSystemPassword: return "원격 암호"
        case .cachedSession: return "세션 유지"
        }
    }
}
