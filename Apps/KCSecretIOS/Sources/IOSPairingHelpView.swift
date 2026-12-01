import KcSecretProtocol
import SwiftUI

struct IOSPairingHelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 14) {
                        Image("BrandIcon")
                            .resizable()
                            .frame(width: 48, height: 48)
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(PairingHelpGuide.title)
                                .font(.headline)
                            Text(PairingHelpGuide.subtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section("4단계 페어링 체크리스트") {
                    ForEach(PairingHelpGuide.steps) { step in
                        HStack(alignment: .top, spacing: 12) {
                            ZStack {
                                Circle()
                                    .fill(Color.indigo.opacity(0.15))
                                    .frame(width: 28, height: 28)
                                Text("\(step.number)")
                                    .font(.caption.bold())
                                    .foregroundStyle(.indigo)
                            }
                            VStack(alignment: .leading, spacing: 4) {
                                Label(step.title, systemImage: step.systemImage)
                                    .font(.subheadline.bold())
                                Text(step.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if let tip = step.tip {
                                    Text("팁: \(tip)")
                                        .font(.caption2)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("자주 묻는 문제 해결 (FAQ)") {
                    ForEach(PairingHelpGuide.faqs) { item in
                        VStack(alignment: .leading, spacing: 5) {
                            Label(item.question, systemImage: item.systemImage)
                                .font(.subheadline.weight(.semibold))
                            Text(item.answer)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .navigationTitle("페어링 도움말")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("완료") { dismiss() }
                }
            }
        }
    }
}

struct IOSPairingHelpDisclosureView: View {
    @State private var isExpanded: Bool = false

    var body: some View {
        DisclosureGroup("페어링 4단계 가이드 & 문제 해결", isExpanded: $isExpanded) {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(PairingHelpGuide.steps) { step in
                    HStack(alignment: .top, spacing: 8) {
                        Text("\(step.number).")
                            .font(.caption.bold())
                            .foregroundStyle(.indigo)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(step.title)
                                .font(.caption.bold())
                            Text(step.detail)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                Divider()
                ForEach(PairingHelpGuide.faqs) { item in
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Q. \(item.question)")
                            .font(.caption.weight(.semibold))
                        Text(item.answer)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .padding(.top, 6)
        }
    }
}
