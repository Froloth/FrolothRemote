import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import SwiftUI

struct VaultAndSettingsView: View {
    @ObservedObject var model: KCSecretMacAppModel

    var body: some View {
        VStack(spacing: 10) {
            if let banner = model.statusBanner {
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
            }

            TabView(selection: $model.selectedWindowTab) {
                VaultManagerTab(model: model)
                    .tabItem { Label("보관함", systemImage: "key.fill") }
                    .tag(0)

                AuditLogTab(model: model)
                    .tabItem { Label("활동 기록", systemImage: "list.bullet.rectangle") }
                    .tag(1)

                SettingsTab(model: model)
                    .tabItem { Label("연결 및 설정", systemImage: "qrcode") }
                    .tag(2)
            }
        }
        .padding(16)
    }
}

private struct VaultManagerTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var title: String = ""
    @State private var envKey: String = ""
    @State private var secretValue: String = ""
    @State private var domain: String = ""
    @State private var username: String = ""
    @State private var tags: String = ""
    @State private var notes: String = ""
    @State private var authLevel: SecretAuthLevel = .standard
    @State private var oneTime: Bool = false
    @State private var ttlMinutes: String = ""
    @State private var pendingDeleteRecord: SecretRecordMetadata?

    var body: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 8) {
                TextField("보관함 검색 (이름, 도메인, 키, 태그)...", text: $model.searchText)
                    .textFieldStyle(.roundedBorder)

                if model.records.isEmpty {
                    VStack(spacing: 10) {
                        Spacer()
                        Image(systemName: "key.horizontal.fill")
                            .font(.system(size: 32))
                            .foregroundStyle(.secondary)
                        Text("저장된 항목이 없습니다")
                            .font(.headline)
                        Text("오른쪽 입력 폼에서 API 키나 웹사이트 로그인을 추가해 보세요.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity)
                } else if model.filteredRecords.isEmpty {
                    VStack(spacing: 8) {
                        Spacer()
                        Text("검색 결과가 없습니다")
                            .font(.headline)
                        Button("검색 초기화") {
                            model.searchText = ""
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity)
                } else {
                    List(model.filteredRecords, id: \.id) { record in
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(record.title).font(.headline)
                                Text("\(record.envKey ?? "-") · \(record.maskedPreview)")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                if let boundDomain = record.domain, !boundDomain.isEmpty {
                                    HStack(spacing: 5) {
                                        Label(boundDomain, systemImage: "globe")
                                        if let user = record.username, !user.isEmpty {
                                            Text("· \(user)")
                                        }
                                    }
                                    .font(.caption2)
                                    .foregroundStyle(Color.accentColor)
                                }
                                if !record.tags.isEmpty {
                                    Text(record.tags.joined(separator: ", "))
                                        .font(.caption2)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            Spacer()
                            Button("복사") { model.copySecretWithAutoClear(record) }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            Button(role: .destructive) {
                                pendingDeleteRecord = record
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .help("삭제")
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .frame(minWidth: 290)

            Form {
                Section("시크릿 추가 · 수정") {
                    TextField("이름 (예: OpenAI API 키)", text: $title)
                    TextField("환경변수 키 (예: OPENAI_API_KEY)", text: $envKey)
                    SecureField("비밀번호 또는 시크릿 값", text: $secretValue)
                    TextField("웹사이트 도메인 (선택, 예: news.hada.io)", text: $domain)
                    TextField("아이디 / 이메일 (선택)", text: $username)
                    TextField("태그 (쉼표로 구분)", text: $tags)
                    TextField("메모", text: $notes)
                    Picker("승인 정책", selection: $authLevel) {
                        Text("기본 · 5분 유지").tag(SecretAuthLevel.standard)
                        Text("엄격 · 매번 Touch ID").tag(SecretAuthLevel.strict)
                    }
                    Toggle("일회용 (첫 사용 후 자동 삭제)", isOn: $oneTime)
                    TextField("유효 시간 (분, 선택)", text: $ttlMinutes)
                    Button("보관함에 저장") {
                        model.saveSecret(
                            title: title.isEmpty ? envKey : title,
                            envKey: envKey,
                            secretValue: secretValue,
                            domain: domain,
                            username: username,
                            tagsRaw: tags,
                            notes: notes,
                            authLevel: authLevel,
                            oneTime: oneTime,
                            ttlMinutes: Int(ttlMinutes)
                        )
                        secretValue = ""
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(secretValue.isEmpty || (title.isEmpty && envKey.isEmpty))
                }
            }
            .formStyle(.grouped)
            .frame(minWidth: 330)
        }
        .alert(
            "'\(pendingDeleteRecord?.title ?? "")' 항목을 삭제할까요?",
            isPresented: Binding(
                get: { pendingDeleteRecord != nil },
                set: { if !$0 { pendingDeleteRecord = nil } }
            )
        ) {
            Button("영구 삭제", role: .destructive) {
                if let record = pendingDeleteRecord {
                    model.deleteRecord(record)
                }
                pendingDeleteRecord = nil
            }
            Button("취소", role: .cancel) {
                pendingDeleteRecord = nil
            }
        } message: {
            Text("삭제된 항목은 보관함에서 영구적으로 제거되며 복구할 수 없습니다.")
        }
    }
}

private struct AuditLogTab: View {
    @ObservedObject var model: KCSecretMacAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("최근 활동 기록")
                    .font(.headline)
                Spacer()
                Button("새로고침") { model.refresh() }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
            }

            if model.auditEntries.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "list.bullet.rectangle")
                        .font(.system(size: 32))
                        .foregroundStyle(.secondary)
                    Text("기록된 활동이 없습니다")
                        .font(.headline)
                    Text("시크릿 저장, 복사, 승인 요청 내역이 비밀번호 값 없이 안전하게 기록됩니다.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity)
            } else {
                List(model.auditEntries) { entry in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(entry.action) — \(entry.keys.joined(separator: ", "))")
                                .font(.callout.weight(.medium))
                            Text("요청: \(entry.callerProcess) · 결과: \(entry.outcome.rawValue)\(entry.authMethod.map { " (\($0.rawValue))" } ?? "")")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text(entry.timestamp, style: .time)
                            .font(.caption2)
                            .foregroundStyle(.tertiary)
                    }
                }
            }
        }
    }
}

private struct SettingsTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var showingPairingHelp: Bool = false
    @State private var showAdvancedInfo: Bool = false
    @State private var pendingDeletePasskey: PasskeyCredentialDescriptor?

    private var isRemoteStopped: Bool {
        model.swiftailSnapshot.state == .stopped || model.swiftailSnapshot.state == .failed
    }

    private var remoteStatusColor: Color {
        switch model.swiftailSnapshot.state {
        case .running: return .green
        case .starting, .needsLogin, .needsMachineAuth: return .orange
        case .stopped, .failed: return .secondary
        }
    }

    private var remoteStatusIcon: String {
        switch model.swiftailSnapshot.state {
        case .running: return "checkmark.circle.fill"
        case .starting, .needsLogin, .needsMachineAuth: return "exclamationmark.circle.fill"
        case .stopped: return "pause.circle.fill"
        case .failed: return "xmark.circle.fill"
        }
    }

    private var remoteStatusLabel: String {
        switch model.swiftailSnapshot.state {
        case .running:
            return "원격 연결 활성화됨"
        case .starting:
            return "원격 연결 시작 중..."
        case .needsLogin:
            return "원격 네트워크 로그인이 필요합니다"
        case .needsMachineAuth:
            return "관리자 기기 승인을 기다리는 중"
        case .stopped:
            return "원격 연결이 꺼져 있습니다"
        case .failed:
            return "원격 연결 오류: \(model.swiftailSnapshot.lastError ?? "다시 시도해 주세요")"
        }
    }

    var body: some View {
        Form {
            // App Header
            Section {
                HStack(spacing: 12) {
                    if let icon = KCSecretMacBrandIcon.nsImage {
                        Image(nsImage: icon)
                            .resizable()
                            .frame(width: 44, height: 44)
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text("kc-secret for Mac")
                            .font(.headline)
                        Text("암호화 시크릿 보관함 · iPhone 원격 승인 호스트 · v0.3.1")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        showingPairingHelp = true
                    } label: {
                        Label("연결 도움말", systemImage: "questionmark.circle")
                    }
                    .buttonStyle(.bordered)
                }
                .padding(.vertical, 2)
            }

            // TOP PRIORITY: iPhone Pairing (QR Code)
            Section("iPhone 연결 (QR 코드)") {
                if isRemoteStopped {
                    HStack(spacing: 10) {
                        Image(systemName: "wifi.exclamationmark")
                            .foregroundStyle(.orange)
                        Text("원격 연결이 꺼져 있습니다. 실시간 원격 승인을 사용하려면 먼저 원격 연결을 켜세요.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button("원격 연결 시작") {
                            model.toggleSwiftail()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.1), in: RoundedRectangle(cornerRadius: 8))
                }

                HStack(spacing: 8) {
                    Image(systemName: model.activePairingInvite == nil ? "iphone.radiowaves.left.and.right" : "checkmark.seal.fill")
                        .foregroundStyle(model.activePairingInvite == nil ? Color.secondary : Color.green)
                    Text(
                        model.activePairingInvite == nil
                            ? "QR 코드나 초대 링크를 만들어 iPhone의 kc-secret 앱과 연결하세요."
                            : "연결 초대가 생성되었습니다. iPhone에서 스캔한 뒤 6자리 코드를 대조하세요."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }

                HStack(spacing: 10) {
                    Button {
                        model.generatePairingInvite()
                    } label: {
                        Label(
                            model.activePairingInvite == nil ? "QR 코드 · 초대 링크 생성" : "초대 다시 만들기",
                            systemImage: "qrcode"
                        )
                    }
                    .buttonStyle(.borderedProminent)

                    if model.pairingLinkPreview != nil {
                        Button {
                            model.copyPairingLink()
                        } label: {
                            Label(
                                model.didCopyPairingLink ? "초대 링크 복사됨" : "초대 링크 복사",
                                systemImage: model.didCopyPairingLink ? "checkmark" : "doc.on.doc"
                            )
                        }
                        .buttonStyle(.bordered)
                    }
                }

                if let qr = model.pairingQRImage, let sas = model.pairingSASCode, let invite = model.activePairingInvite {
                    HStack(alignment: .top, spacing: 20) {
                        VStack(spacing: 6) {
                            Image(decorative: qr, scale: 1.0)
                                .interpolation(.none)
                                .resizable()
                                .aspectRatio(1, contentMode: .fit)
                                .frame(width: 196, height: 196)
                                .padding(14)
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 14))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 14)
                                        .stroke(Color.black.opacity(0.08), lineWidth: 1)
                                )
                                .shadow(color: .black.opacity(0.08), radius: 6, y: 2)

                            Text("iPhone 앱 > Mac 연결 탭에서 스캔")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }

                        VStack(alignment: .leading, spacing: 12) {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("6자리 확인 코드")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Text(sas)
                                    .font(.system(size: 30, weight: .bold, design: .monospaced))
                                    .tracking(3)
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 8)
                                    .background(Color.accentColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 10))
                                    .textSelection(.enabled)
                                Text("iPhone 화면에 표시되는 6자리 코드와 일치하는지 확인하세요.")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }

                            VStack(alignment: .leading, spacing: 3) {
                                Text("대상 Mac: \(invite.hostDisplayName)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text("만료 시각: \(invite.expiresAt, style: .time) (5분간 유효)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding(.vertical, 6)
                }
            }

            // Security & Approval Policy
            Section("보안 및 승인 정책") {
                Toggle("iPhone 원격 잠금 해제 허용 (Face ID / 패스키)", isOn: $model.settings.allowRemoteIOSUnlock)
                    .onChange(of: model.settings.allowRemoteIOSUnlock) { _, _ in model.updateRemoteSettings() }

                Toggle("원격 Mac 시스템 암호 대체 입력 허용 (기본 꺼짐)", isOn: $model.settings.allowRemoteSystemPasswordFallback)
                    .onChange(of: model.settings.allowRemoteSystemPasswordFallback) { _, _ in model.updateRemoteSettings() }

                Text("시스템 암호 대체 입력은 보안을 위해 기본 꺼짐 상태입니다. 켜면 종단간 암호화와 5회 실패 시 15분 잠금이 적용됩니다.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            // Remote Network Control
            Section("원격 연결") {
                HStack(spacing: 8) {
                    Image(systemName: remoteStatusIcon)
                        .foregroundStyle(remoteStatusColor)
                    Text(remoteStatusLabel)
                        .font(.callout.weight(.medium))
                    Spacer()
                    Button(isRemoteStopped ? "원격 연결 시작" : "원격 연결 중지") {
                        model.toggleSwiftail()
                    }
                    .buttonStyle(.bordered)
                }
                if let loginURL = model.swiftailSnapshot.loginURL {
                    Link("원격 네트워크 로그인 열기", destination: loginURL)
                }
            }

            // Registered Passkeys
            Section("등록된 패스키") {
                if model.passkeys.isEmpty {
                    Text("아직 등록된 패스키가 없습니다.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(model.passkeys, id: \.credentialID) { pk in
                        HStack {
                            Text(pk.label)
                                .font(.callout.weight(.medium))
                            Spacer()
                            Button(role: .destructive) {
                                pendingDeletePasskey = pk
                            } label: {
                                Image(systemName: "trash")
                            }
                            .buttonStyle(.borderless)
                            .help("패스키 삭제")
                        }
                    }
                }
            }

            // Collapsed Technical Details
            Section {
                DisclosureGroup("고급 / 기술 정보", isExpanded: $showAdvancedInfo) {
                    LabeledContent("원격 전송 상태", value: model.swiftailSnapshot.state.rawValue)
                    if let fqdn = model.swiftailSnapshot.fqdn {
                        LabeledContent("호스트 주소", value: fqdn)
                            .font(.caption.monospaced())
                    }
                    if let link = model.pairingLinkPreview {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("현재 초대 링크")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(link)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.tertiary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                        }
                    }
                    if !model.passkeys.isEmpty {
                        ForEach(model.passkeys, id: \.credentialID) { pk in
                            LabeledContent(pk.label, value: "RP: \(pk.rpID) · signCount: \(pk.signCount)")
                                .font(.caption2.monospaced())
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showingPairingHelp) {
            MacPairingHelpSheetView()
        }
        .alert(
            "'\(pendingDeletePasskey?.label ?? "")' 패스키를 삭제할까요?",
            isPresented: Binding(
                get: { pendingDeletePasskey != nil },
                set: { if !$0 { pendingDeletePasskey = nil } }
            )
        ) {
            Button("삭제", role: .destructive) {
                if let pk = pendingDeletePasskey {
                    model.deletePasskey(pk)
                }
                pendingDeletePasskey = nil
            }
            Button("취소", role: .cancel) {
                pendingDeletePasskey = nil
            }
        } message: {
            Text("삭제한 패스키는 원격 인증에 더 이상 사용할 수 없습니다.")
        }
    }
}
