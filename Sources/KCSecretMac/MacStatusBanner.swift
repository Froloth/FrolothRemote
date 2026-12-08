import KcSecretAppCore
import KcSecretDesign
import SwiftUI

enum MacStatusBannerKind: Equatable {
    case info
    case success
    case error

    init(_ kind: StatusKind) {
        switch kind {
        case .info: self = .info
        case .success: self = .success
        case .error: self = .error
        }
    }

    var statusKind: StatusKind {
        switch self {
        case .info: return .info
        case .success: return .success
        case .error: return .error
        }
    }

    var systemImage: String {
        switch self {
        case .info: return "info.circle.fill"
        case .success: return "checkmark.circle.fill"
        case .error: return "exclamationmark.triangle.fill"
        }
    }

    var tint: Color {
        switch self {
        case .info: return .accentColor
        case .success: return .green
        case .error: return .red
        }
    }
}

/// View projection of `core.status.current`. The feed is owned by `AppCore`; this type only adds presentation.
struct MacStatusBannerMessage: Equatable, Identifiable {
    let id: UUID
    let kind: MacStatusBannerKind
    let text: String

    init(_ message: StatusMessage) {
        self.id = message.id
        self.kind = MacStatusBannerKind(message.kind)
        self.text = message.text
    }
}

struct MacStatusBannerView: View {
    let banner: MacStatusBannerMessage
    var onDismiss: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: banner.kind.systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(banner.kind.tint)
                .padding(.top, 1)

            Text(banner.text)
                .font(.caption)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 4)

            if let onDismiss {
                Button {
                    onDismiss()
                } label: {
                    Image(systemName: "xmark")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("알림 닫기")
                .accessibilityLabel("알림 닫기")
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(banner.kind.tint.opacity(0.12), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(banner.kind.tint.opacity(0.25), lineWidth: 1)
        )
    }
}
