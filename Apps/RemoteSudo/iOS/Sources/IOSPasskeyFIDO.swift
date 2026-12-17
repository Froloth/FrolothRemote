import AuthenticationServices
import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDesign
import KcSecretProtocol
import SwiftUI
import UIKit

enum IOSPasskeyFIDOError: LocalizedError {
    case invalidRelyingPartyID
    case missingPresentationWindow
    case passkeyNotRegistered
    case cancelled
    case associatedDomainNotConfigured(rpID: String)
    case unexpectedCredentialType
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .invalidRelyingPartyID:
            "패스키 도메인(예: example.com)을 올바르게 입력하세요."
        case .missingPresentationWindow:
            "활성 앱 창을 찾지 못했습니다. 앱을 연 상태에서 다시 시도하세요."
        case .passkeyNotRegistered:
            "등록된 패스키(FIDO)가 없습니다. 설정에서 먼저 패스키를 등록하세요."
        case .cancelled:
            "패스키 인증을 취소했습니다."
        case .associatedDomainNotConfigured(let rpID):
            "'\(rpID)' 도메인의 앱 연결(webcredentials / apple-app-site-association)이 아직 구성되지 않았습니다."
        case .unexpectedCredentialType:
            "지원하지 않는 패스키 응답 형식입니다."
        case .failed(let message):
            message
        }
    }
}

struct IOSPasskeyRegistrationOutcome: Sendable {
    let credentialID: Data
    let rawAttestationObject: Data
    let rawClientDataJSON: Data
}

struct IOSPasskeyAssertionOutcome: Sendable {
    let credentialID: Data
    let rawAuthenticatorData: Data
    let rawClientDataJSON: Data
    let signature: Data
}

/// Native iOS FIDO2 / WebAuthn bridge over `AuthenticationServices`.
/// Supports both iPhone platform passkeys (Face ID) and physical FIDO2 security keys
/// once `webcredentials:<rpID>` associated domains are configured.
@MainActor
final class IOSPasskeyFIDOAuthenticator {
    private var activeRunner: AuthRunner?

    static func normalizeRelyingPartyID(_ raw: String) -> String? {
        var cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if cleaned.hasPrefix("https://") {
            cleaned = String(cleaned.dropFirst("https://".count))
        } else if cleaned.hasPrefix("http://") {
            cleaned = String(cleaned.dropFirst("http://".count))
        }
        if let slash = cleaned.firstIndex(of: "/") {
            cleaned = String(cleaned[..<slash])
        }
        if let colon = cleaned.firstIndex(of: ":") {
            cleaned = String(cleaned[..<colon])
        }
        guard !cleaned.isEmpty,
              cleaned.contains("."),
              !cleaned.contains(" "),
              !cleaned.hasPrefix("."),
              !cleaned.hasSuffix(".") else {
            return nil
        }
        return cleaned
    }

    static func activePresentationAnchor() -> ASPresentationAnchor? {
        let scenes = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
        let activeScene = scenes.first(where: { $0.activationState == .foregroundActive })
            ?? scenes.first(where: { $0.activationState == .foregroundInactive })
            ?? scenes.first
        return activeScene?.windows.first(where: \.isKeyWindow) ?? activeScene?.windows.first
    }

    func registerPasskey(
        rpID: String,
        challenge: Data,
        userName: String,
        userID: Data
    ) async throws -> IOSPasskeyRegistrationOutcome {
        guard let normalizedRPID = Self.normalizeRelyingPartyID(rpID) else {
            throw IOSPasskeyFIDOError.invalidRelyingPartyID
        }
        guard let anchor = Self.activePresentationAnchor() else {
            throw IOSPasskeyFIDOError.missingPresentationWindow
        }

        let platformProvider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: normalizedRPID)
        let platformRequest = platformProvider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: userName,
            userID: userID
        )
        platformRequest.userVerificationPreference = .required

        let authorization = try await perform(requests: [platformRequest], rpID: normalizedRPID, anchor: anchor)
        guard let registration = authorization.credential as? any ASAuthorizationPublicKeyCredentialRegistration,
              let attestation = registration.rawAttestationObject else {
            throw IOSPasskeyFIDOError.unexpectedCredentialType
        }
        return IOSPasskeyRegistrationOutcome(
            credentialID: registration.credentialID,
            rawAttestationObject: attestation,
            rawClientDataJSON: registration.rawClientDataJSON
        )
    }

    func assertPasskey(
        rpID: String,
        challenge: Data,
        allowedCredentialIDs: [Data]
    ) async throws -> IOSPasskeyAssertionOutcome {
        guard let normalizedRPID = Self.normalizeRelyingPartyID(rpID) else {
            throw IOSPasskeyFIDOError.invalidRelyingPartyID
        }
        guard let anchor = Self.activePresentationAnchor() else {
            throw IOSPasskeyFIDOError.missingPresentationWindow
        }

        let platformProvider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: normalizedRPID)
        let platformRequest = platformProvider.createCredentialAssertionRequest(challenge: challenge)
        platformRequest.userVerificationPreference = .required
        if !allowedCredentialIDs.isEmpty {
            platformRequest.allowedCredentials = allowedCredentialIDs.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }

        let securityKeyProvider = ASAuthorizationSecurityKeyPublicKeyCredentialProvider(relyingPartyIdentifier: normalizedRPID)
        let securityKeyRequest = securityKeyProvider.createCredentialAssertionRequest(challenge: challenge)
        securityKeyRequest.userVerificationPreference = .required
        if !allowedCredentialIDs.isEmpty {
            securityKeyRequest.allowedCredentials = allowedCredentialIDs.map {
                ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor(
                    credentialID: $0,
                    transports: ASAuthorizationSecurityKeyPublicKeyCredentialDescriptor.Transport.allSupported
                )
            }
        }

        let authorization = try await perform(
            requests: [platformRequest, securityKeyRequest],
            rpID: normalizedRPID,
            anchor: anchor
        )
        guard let assertion = authorization.credential as? any ASAuthorizationPublicKeyCredentialAssertion,
              let authData = assertion.rawAuthenticatorData,
              let signature = assertion.signature else {
            throw IOSPasskeyFIDOError.unexpectedCredentialType
        }
        return IOSPasskeyAssertionOutcome(
            credentialID: assertion.credentialID,
            rawAuthenticatorData: authData,
            rawClientDataJSON: assertion.rawClientDataJSON,
            signature: signature
        )
    }

    private func perform(
        requests: [ASAuthorizationRequest],
        rpID: String,
        anchor: ASPresentationAnchor
    ) async throws -> ASAuthorization {
        try await withCheckedThrowingContinuation { continuation in
            let runner = AuthRunner(anchor: anchor, rpID: rpID) { [weak self] result in
                self?.activeRunner = nil
                continuation.resume(with: result)
            }
            self.activeRunner = runner
            let controller = ASAuthorizationController(authorizationRequests: requests)
            controller.delegate = runner
            controller.presentationContextProvider = runner
            controller.performRequests()
        }
    }

    @MainActor
    private final class AuthRunner: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
        private let anchor: ASPresentationAnchor
        private let rpID: String
        private var completion: ((Result<ASAuthorization, Error>) -> Void)?

        init(anchor: ASPresentationAnchor, rpID: String, completion: @escaping (Result<ASAuthorization, Error>) -> Void) {
            self.anchor = anchor
            self.rpID = rpID
            self.completion = completion
        }

        func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
            anchor
        }

        func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
            let finish = completion
            completion = nil
            finish?(.success(authorization))
        }

        func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
            let finish = completion
            completion = nil
            finish?(.failure(Self.mapError(error, rpID: rpID)))
        }

        private static func mapError(_ error: Error, rpID: String) -> Error {
            if let authError = error as? ASAuthorizationError {
                switch authError.code {
                case .canceled:
                    return IOSPasskeyFIDOError.cancelled
                case .failed, .invalidResponse, .notHandled:
                    let lower = authError.localizedDescription.lowercased()
                    if lower.contains("associated") || lower.contains("webcredentials") || lower.contains("domain") {
                        return IOSPasskeyFIDOError.associatedDomainNotConfigured(rpID: rpID)
                    }
                    return IOSPasskeyFIDOError.failed(authError.localizedDescription)
                default:
                    return IOSPasskeyFIDOError.failed(authError.localizedDescription)
                }
            }
            return IOSPasskeyFIDOError.failed(error.localizedDescription)
        }
    }
}

struct PasskeyFIDOSettingsSheet: View {
    @Bindable var model: KCSecretIOSAppModel
    @Environment(\.dismiss) private var dismiss
    @State private var rpIDInput: String = ""
    @State private var isBusy = false
    @State private var feedbackMessage: String?
    @State private var feedbackIsError = false
    @State private var copiedAASA = false

    private var appIdentifier: String {
        let bundleID = Bundle.main.bundleIdentifier ?? "io.remotesudo.ios"
        if let rawGroup = Bundle.main.object(forInfoDictionaryKey: "KCSecretKeychainAccessGroup") as? String,
           let dot = rawGroup.firstIndex(of: ".") {
            let prefix = String(rawGroup[..<dot])
            if prefix.count == 10 {
                return "\(prefix).\(bundleID)"
            }
        }
        return "<TEAM_ID>.\(bundleID)"
    }

    private var aasaJSON: String {
        """
        {
          "webcredentials": {
            "apps": [
              "\(appIdentifier)"
            ]
          }
        }
        """
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        Image(systemName: "person.badge.key.fill")
                            .font(DesignTokens.Typography.title)
                            .foregroundStyle(
                                model.fidoPasskeyProfile != nil
                                    ? DesignTokens.Colors.accent
                                    : DesignTokens.Colors.textSecondary
                            )
                        VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                            Text(model.fidoPasskeyProfile != nil ? "패스키(FIDO) 준비됨" : "패스키(FIDO) 미등록")
                                .font(DesignTokens.Typography.headline)
                                .foregroundStyle(DesignTokens.Colors.textPrimary)
                            Text(
                                model.fidoPasskeyProfile.map { "도메인: \($0.rpID)" }
                                    ?? "등록하면 푸시 알림 길게 누르기 카드에 패스키(FIDO) 승인 버튼이 표시됩니다."
                            )
                            .font(DesignTokens.Typography.footnote)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                        }
                        Spacer(minLength: 0)
                        RemoteSudoStatusPill(
                            model.fidoPasskeyProfile != nil ? "활성" : "대기",
                            systemImage: model.fidoPasskeyProfile != nil ? "checkmark.shield.fill" : "shield",
                            tone: model.fidoPasskeyProfile != nil ? .success : .neutral
                        )
                    }
                    .padding(.vertical, DesignTokens.Spacing.xs)
                }

                if let feedbackMessage {
                    Section {
                        Label(
                            feedbackMessage,
                            systemImage: feedbackIsError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill"
                        )
                        .font(DesignTokens.Typography.footnote)
                        .foregroundStyle(feedbackIsError ? DesignTokens.Colors.danger : DesignTokens.Colors.success)
                    }
                }

                Section("연결 도메인") {
                    TextField("예: example.com", text: $rpIDInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.URL)
                        .font(DesignTokens.Typography.metricMono)

                    Button {
                        Task { await registerPasskey() }
                    } label: {
                        HStack {
                            Label("이 iPhone 패스키(FIDO) 등록", systemImage: "person.badge.key.fill")
                            Spacer()
                            if isBusy { ProgressView().controlSize(.small) }
                        }
                    }
                    .disabled(isBusy || IOSPasskeyFIDOAuthenticator.normalizeRelyingPartyID(rpIDInput) == nil)

                    if model.fidoPasskeyProfile != nil {
                        Button {
                            Task { await testPasskey() }
                        } label: {
                            Label("패스키 인증 테스트", systemImage: "checkmark.seal")
                        }
                        .disabled(isBusy)

                        Button(role: .destructive) {
                            Task { await removePasskey() }
                        } label: {
                            Label("패스키 등록 해제", systemImage: "trash")
                        }
                        .disabled(isBusy)
                    }
                }

                Section {
                    VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
                        Text("1. 내 도메인의 /.well-known/apple-app-site-association 경로에 아래 JSON을 올리세요.")
                            .font(DesignTokens.Typography.footnote)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                        Text(aasaJSON)
                            .font(DesignTokens.Typography.caption2Mono)
                            .foregroundStyle(DesignTokens.Colors.textPrimary)
                            .textSelection(.enabled)
                            .padding(DesignTokens.Spacing.sm)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                DesignTokens.Colors.surface,
                                in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                                    .strokeBorder(DesignTokens.Colors.border, lineWidth: IOSLayout.cardBorderWidth)
                            )
                        Button {
                            UIPasteboard.general.string = aasaJSON
                            copiedAASA = true
                        } label: {
                            Label(copiedAASA ? "JSON 복사됨" : "AASA JSON 복사", systemImage: copiedAASA ? "checkmark" : "doc.on.doc")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Text("2. Xcode 앱 권한에 webcredentials:\(IOSPasskeyFIDOAuthenticator.normalizeRelyingPartyID(rpIDInput) ?? "내도메인")을 추가해 빌드하세요.")
                            .font(DesignTokens.Typography.footnote)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                    }
                    .padding(.vertical, DesignTokens.Spacing.xs)
                } header: {
                    Text("웹사이트 연결 안내")
                }
            }
            .navigationTitle("패스키(FIDO)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("완료") { dismiss() }
                }
            }
            .onAppear {
                rpIDInput = model.fidoRelyingPartyID ?? model.fidoPasskeyProfile?.rpID ?? ""
            }
        }
    }

    private func registerPasskey() async {
        isBusy = true
        feedbackMessage = nil
        defer { isBusy = false }
        do {
            try await model.registerFIDOPasskey(rpID: rpIDInput)
            feedbackIsError = false
            feedbackMessage = "패스키(FIDO)를 등록하고 Mac과 동기화했습니다. 이제 알림에서도 패스키 승인을 쓸 수 있습니다."
        } catch {
            feedbackIsError = true
            feedbackMessage = error.localizedDescription
        }
    }

    private func testPasskey() async {
        isBusy = true
        feedbackMessage = nil
        defer { isBusy = false }
        do {
            try await model.testFIDOPasskey()
            feedbackIsError = false
            feedbackMessage = "패스키(FIDO) 서명 검증에 성공했습니다."
        } catch {
            feedbackIsError = true
            feedbackMessage = error.localizedDescription
        }
    }

    private func removePasskey() async {
        isBusy = true
        feedbackMessage = nil
        defer { isBusy = false }
        await model.removeFIDOPasskey()
        feedbackIsError = false
        feedbackMessage = "등록된 패스키(FIDO)를 해제했습니다."
    }
}
