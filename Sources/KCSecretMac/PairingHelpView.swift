import KcSecretProtocol
import SwiftUI

struct MacPairingHelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                if let icon = KCSecretMacBrandIcon.nsImage {
                    Image(nsImage: icon)
                        .resizable()
                        .frame(width: 40, height: 40)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(PairingHelpGuide.title)
                        .font(.title3.bold())
                    Text(PairingHelpGuide.subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("닫기") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    PairingChecklistContent()
                    Divider()
                    PairingFAQContent()
                }
                .padding(16)
            }
        }
        .frame(width: 540, height: 560)
    }
}

struct MacPairingHelpDisclosureView: View {
    @State private var isExpanded: Bool = false

    var body: some View {
        DisclosureGroup("페어링 단계별 가이드 및 문제 해결 (30초 안내)", isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 14) {
                PairingChecklistContent()
                Divider()
                PairingFAQContent()
            }
            .padding(.top, 8)
        }
        .font(.callout.weight(.medium))
    }
}

private struct PairingChecklistContent: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("4단계 페어링 체크리스트")
                .font(.headline)

            ForEach(PairingHelpGuide.steps) { step in
                HStack(alignment: .top, spacing: 10) {
                    ZStack {
                        Circle()
                            .fill(Color.accentColor.opacity(0.16))
                            .frame(width: 26, height: 26)
                        Text("\(step.number)")
                            .font(.caption.bold())
                            .foregroundStyle(Color.accentColor)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Label(step.title, systemImage: step.systemImage)
                            .font(.subheadline.bold())
                        Text(step.detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let tip = step.tip {
                            Text("팁: \(tip)")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 10))
            }
        }
    }
}

private struct PairingFAQContent: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("자주 묻는 문제 해결 (FAQ)")
                .font(.headline)

            ForEach(PairingHelpGuide.faqs) { item in
                VStack(alignment: .leading, spacing: 4) {
                    Label(item.question, systemImage: item.systemImage)
                        .font(.subheadline.weight(.semibold))
                    Text(item.answer)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
            }
        }
    }
}
