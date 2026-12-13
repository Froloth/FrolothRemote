import KcSecretProtocol
import KcSecretDesign
import SwiftUI

/// Mac help content. Apple Account CloudKit auto-sync is the primary path; Swiftail, manual QR and Passkey are
/// advanced options and reuse the shared guide from `KcSecretProtocol`.
enum MacConnectionGuide {
    static let title = "Mac ↔ iPhone 연결 가이드"
    static let subtitle = "같은 Apple 계정 · CloudKit 자동 동기화"

    static let steps: [PairingHelpStep] = [
        PairingHelpStep(
            number: 1,
            title: "자동 동기화 켜기",
            detail: "Mac과 iPhone에서 같은 Apple 계정으로 iCloud에 로그인하고 자동 동기화를 켭니다.",
            tip: nil,
            systemImage: "icloud"
        ),
        PairingHelpStep(
            number: 2,
            title: "기기 동기화",
            detail: "iPhone RemoteSudo에서 동기화를 실행하면 양쪽 기기 키가 자동으로 등록됩니다.",
            tip: nil,
            systemImage: "iphone.and.arrow.forward"
        ),
        PairingHelpStep(
            number: 3,
            title: "연결 확인 및 원격 승인",
            detail: "등록 기기와 마지막 CloudKit 성공 시각이 표시되면 iPhone Face ID 잠금 해제와 원격 승인을 사용할 수 있습니다.",
            tip: "Mac 화면이 잠겨 있으면 Mac 인증이 필요한 작업은 거절됩니다.",
            systemImage: "faceid"
        ),
    ]

    static let faqs: [PairingFAQItem] = [
        PairingFAQItem(
            id: "no-device",
            question: "등록 기기가 0대로 표시될 때",
            answer: "양쪽 Apple 계정과 자동 동기화 상태를 확인한 뒤 iPhone과 Mac에서 지금 동기화를 실행하세요.",
            systemImage: "iphone.slash"
        ),
        PairingFAQItem(
            id: "unconfirmed",
            question: "마지막 CloudKit 성공이 '미확인'일 때",
            answer: "iCloud 로그인 상태와 네트워크를 확인한 뒤 지금 동기화로 다시 시도하세요.",
            systemImage: "questionmark.icloud"
        ),
    ]
}

struct MacPairingHelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                if let icon = KCSecretMacBrandIcon.nsImage {
                    Image(nsImage: icon)
                        .resizable()
                        .scaledToFit()
                        .scaledSquare(40, relativeTo: .title3)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(MacConnectionGuide.title)
                        .font(.title3.bold())
                    Text(MacConnectionGuide.subtitle)
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                }
                Spacer()
                Button("닫기") { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
            .padding(16)

            Divider()

            ScrollView {
                MacPairingHelpBody()
                    .padding(16)
            }
        }
        .frame(minWidth: 540, idealWidth: 540, maxWidth: 540, minHeight: 480, idealHeight: 600, maxHeight: 600)
    }
}

struct MacPairingHelpDisclosureView: View {
    @State private var isExpanded: Bool = false

    var body: some View {
        DisclosureGroup("연결 가이드 및 문제 해결", isExpanded: $isExpanded) {
            MacPairingHelpBody()
                .padding(.top, 8)
        }
        .font(.callout.weight(.medium))
    }
}

/// CloudKit steps and FAQ first; the Swiftail/QR/Passkey material stays inside a collapsed Advanced disclosure.
private struct MacPairingHelpBody: View {
    @State private var showsAdvanced = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HelpStepList(title: "CloudKit 자동 연결", steps: MacConnectionGuide.steps)
            Divider()
            HelpFAQList(title: "자주 묻는 문제 해결 (FAQ)", faqs: MacConnectionGuide.faqs)
            Divider()
            DisclosureGroup("고급: Swiftail P2P · 수동 QR · Passkey", isExpanded: $showsAdvanced) {
                VStack(alignment: .leading, spacing: 18) {
                    Text("CloudKit을 쓸 수 없거나 같은 Apple 계정이 아닌 기기를 연결해야 할 때만 사용하세요.")
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                    HelpStepList(title: "Swiftail · 수동 QR 페어링 단계", steps: PairingHelpGuide.steps)
                    HelpFAQList(title: "Swiftail · QR 문제 해결", faqs: PairingHelpGuide.faqs)
                }
                .padding(.top, 8)
            }
            .font(.callout.weight(.medium))
        }
    }
}

private struct HelpStepList: View {
    let title: String
    let steps: [PairingHelpStep]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)

            ForEach(steps) { step in
                HStack(alignment: .top, spacing: 10) {
                    ZStack {
                        Circle()
                            .fill(DesignTokens.Colors.accent.opacity(0.16))
                            .scaledSquare(26, relativeTo: .caption)
                        Text("\(step.number)")
                            .font(.caption.bold())
                            .foregroundStyle(DesignTokens.Colors.accent)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Label(step.title, systemImage: step.systemImage)
                            .font(.subheadline.bold())
                        Text(step.detail)
                            .font(.caption)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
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

private struct HelpFAQList: View {
    let title: String
    let faqs: [PairingFAQItem]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title)
                .font(.headline)

            ForEach(faqs) { item in
                VStack(alignment: .leading, spacing: 4) {
                    Label(item.question, systemImage: item.systemImage)
                        .font(.subheadline.weight(.semibold))
                    Text(item.answer)
                        .font(.caption)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
            }
        }
    }
}
