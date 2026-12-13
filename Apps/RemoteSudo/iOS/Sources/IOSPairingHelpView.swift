import KcSecretDesign
import SwiftUI

struct IOSPairingHelpSheetView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Apple 계정으로 연결") {
                    step(
                        "1. 자동 동기화 켜기",
                        detail: "Mac과 iPhone에서 같은 Apple 계정으로 로그인하고 자동 동기화를 켭니다.",
                        icon: "icloud"
                    )
                    step(
                        "2. 지금 동기화",
                        detail: "연결된 Mac 카드가 표시되면 바로 화면 제어와 원격 승인을 시작할 수 있습니다.",
                        icon: "arrow.clockwise"
                    )
                }

                Section {
                    DisclosureGroup("수동 연결 · QR 페어링 (선택)") {
                        step(
                            "Mac에서 초대 생성",
                            detail: "Mac RemoteSudo의 수동 QR에서 QR 또는 초대 링크를 만듭니다.",
                            icon: "laptopcomputer"
                        )
                        step(
                            "QR 스캔 또는 링크 붙여넣기",
                            detail: "만료된 초대는 Mac에서 다시 생성합니다.",
                            icon: "qrcode"
                        )
                        step(
                            "6자리 코드 확인",
                            detail: "양쪽 기기의 6자리 코드가 같으면 양쪽에서 확인을 누릅니다.",
                            icon: "checkmark.shield"
                        )
                    }
                }
            }
            .navigationTitle("연결 도움말")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("완료") { dismiss() } }
            }
        }
    }

    private func step(_ title: String, detail: String, icon: String) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
            Label(title, systemImage: icon).font(DesignTokens.Typography.subheadline.bold())
            Text(detail).font(DesignTokens.Typography.footnote).foregroundStyle(DesignTokens.Colors.textSecondary)
        }
        .padding(.vertical, DesignTokens.Spacing.xs)
    }
}
