import KcSecretAppCore
import KcSecretCrypto
import KcSecretMacRuntime
import KcSecretProtocol
import SwiftUI

// MARK: - Tab 2: 기기 및 설정 (CloudKit first; Swiftail / QR / Passkey under Advanced)

struct DevicesAndSettingsTab: View {
    @ObservedObject var model: KCSecretMacAppModel
    @State private var showingPairingHelp: Bool = false
    @State private var showBridgeAndLease: Bool = false
    @State private var showAdvanced: Bool = false
    @State private var pendingDeletePasskey: PasskeyCredentialDescriptor?
    @State private var pendingRemoveDevice: DeviceKeyDescriptor?

    @State private var bridgeKeyName = ""
    @State private var bridgeService = ""
    @State private var bridgeAccount = ""
    @State private var bridgeClass = "genp"
    @State private var peerDeviceName = "Owner iPhone"
    @State private var peerPublicKeyB64 = ""

    private var status: MacCloudKitStatusSummary { model.cloudKitStatus }

    private var isSwiftailStopped: Bool {
        model.swiftailSnapshot.state == .stopped || model.swiftailSnapshot.state == .failed
    }

    private static var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        if let build, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    var body: some View {
        Form {
            cloudKitStatusSection

            if !model.core.inbox.items.isEmpty {
                Section("도착한 교차 기기 승인 요청 (\(model.core.inbox.items.count))") {
                    ForEach(model.core.inbox.items) { item in
                        RemoteApprovalCardView(item: item, model: model)
                    }
                }
            }

            trustedDevicesSection
            policySection
            leasesSection
            bridgeSection
            advancedSection
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showingPairingHelp) {
            MacPairingHelpSheetView()
        }
        .alert(
            "'\(pendingRemoveDevice?.deviceName ?? "")' 기기 등록을 해제할까요?",
            isPresented: Binding(
                get: { pendingRemoveDevice != nil },
                set: { if !$0 { pendingRemoveDevice = nil } }
            )
        ) {
            Button("제거", role: .destructive) {
                if let dev = pendingRemoveDevice {
                    model.removePairedDevice(dev)
                }
                pendingRemoveDevice = nil
            }
            Button("취소", role: .cancel) { pendingRemoveDevice = nil }
        } message: {
            Text("제거된 기기는 다시 CloudKit 동기화를 실행할 때까지 원격 승인에 사용할 수 없습니다.")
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
            Button("취소", role: .cancel) { pendingDeletePasskey = nil }
        } message: {
            Text("삭제한 패스키는 원격 웹 인증에 더 이상 사용할 수 없습니다.")
        }
    }

    // MARK: 1. CloudKit status (three independent facts)

    private var heroTitle: String {
        if !status.autoSyncEnabled { return "CloudKit 자동 동기화가 꺼져 있습니다" }
        if case .failed = status.phase { return "최근 CloudKit 동기화에 실패했습니다" }
        if status.deviceCount == 0 { return "등록된 신뢰 기기가 없습니다" }
        if status.lastSuccessAt == nil { return "기기는 등록됐지만 CloudKit 연결은 미확인입니다" }
        return "iPhone · Apple 기기 원격 승인 준비 완료"
    }

    private var heroDetail: String {
        if !status.autoSyncEnabled {
            return "아래 '보안 및 동기화 정책'에서 켜기 전까지 이 Mac은 CloudKit으로 동기화하거나 원격 승인을 받지 않습니다."
        }
        if case .failed(let message) = status.phase {
            return "동기화 오류: \(message) — '지금 동기화'로 다시 시도하세요."
        }
        if status.deviceCount == 0 {
            return "같은 Apple 계정의 iPhone/Watch 앱에서 동기화를 1회 실행하면 자동으로 등록됩니다."
        }
        if status.lastSuccessAt == nil {
            return "'지금 동기화'로 CloudKit 연결을 확인하세요."
        }
        return "Mac 암호 없이 iPhone Face ID로 승인·잠금 해제할 수 있습니다."
    }

    private var cloudKitStatusSection: some View {
        Section {
            HStack(spacing: 14) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(status.tint.opacity(0.14))
                        .frame(width: 48, height: 48)
                    Image(systemName: status.systemImage)
                        .font(.system(size: 22, weight: .semibold))
                        .foregroundStyle(status.tint)
                }

                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 6) {
                        Text(heroTitle)
                            .font(.headline)

                        Text("v\(Self.appVersionDisplay)")
                            .font(.caption2.monospaced())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.secondary.opacity(0.14), in: Capsule())
                            .foregroundStyle(.secondary)
                    }
                    Text(heroDetail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer()

                VStack(alignment: .trailing, spacing: 6) {
                    Button {
                        model.syncNow()
                    } label: {
                        if model.core.sync.phase == .syncing {
                            HStack(spacing: 5) {
                                ProgressView().controlSize(.small)
                                Text("동기화 중…")
                            }
                        } else {
                            Label("지금 동기화", systemImage: "arrow.triangle.2.circlepath")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.core.sync.phase == .syncing || !status.autoSyncEnabled)

                    HStack(spacing: 6) {
                        Button("대기 요청 확인") {
                            model.refreshRemoteRelayRequests()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(!status.autoSyncEnabled)

                        Button {
                            showingPairingHelp = true
                        } label: {
                            Image(systemName: "questionmark.circle")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .accessibilityLabel("연결 도움말")
                    }
                }
            }
            .padding(.vertical, 4)

            LabeledContent("자동 동기화") {
                Label(status.autoSyncEnabled ? "켜짐" : "꺼짐", systemImage: status.autoSyncEnabled ? "checkmark.circle.fill" : "minus.circle")
                    .foregroundStyle(status.autoSyncEnabled ? .green : .secondary)
            }
            LabeledContent("등록 기기", value: "\(status.deviceCount)대")
            LabeledContent("마지막 CloudKit 성공") {
                if let at = status.lastSuccessAt {
                    Text(at.formatted(date: .abbreviated, time: .shortened))
                } else {
                    Text("미확인").foregroundStyle(.secondary)
                }
            }
            if let failure = status.failureText {
                Label(failure, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    // MARK: 2. Trusted devices

    private var trustedDevicesSection: some View {
        Section("등록된 신뢰 기기 (\(model.pairedDevices.count))") {
            if model.pairedDevices.isEmpty {
                Text("등록된 신뢰 기기가 없습니다. iPhone 앱에서 동기화를 실행하세요. CloudKit을 쓸 수 없을 때만 '고급'의 수동 QR 페어링을 사용합니다.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.pairedDevices, id: \.deviceID) { dev in
                    HStack(spacing: 10) {
                        Image(systemName: PairedDeviceDisplay.systemImage(forDeviceName: dev.deviceName))
                            .font(.body)
                            .foregroundStyle(Color.accentColor)
                            .frame(width: 22)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(dev.deviceName)
                                .font(.callout.weight(.medium))
                            Text("\(PairedDeviceDisplay.classLabel(forDeviceName: dev.deviceName)) · P-256 신뢰 키 \(dev.deviceID.uuidString.prefix(8))…")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Label("등록됨", systemImage: "checkmark.seal.fill")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("제거", role: .destructive) {
                            pendingRemoveDevice = dev
                        }
                        .buttonStyle(.borderless)
                        .controlSize(.small)
                    }
                }
            }
        }
    }

    // MARK: 3. Policy

    private var policySection: some View {
        Section("보안 및 동기화 정책") {
            Toggle("CloudKit Private DB 자동 동기화 및 교차 승인", isOn: model.settingBinding(\.cloudKitSyncEnabled))

            Toggle("iPhone Face ID 원격 승인 및 잠금 해제 허용", isOn: model.settingBinding(\.allowRemoteIOSUnlock))

            Toggle("Apple Watch 고위험(.strict / 1회성 / 셸) 승인 허용", isOn: model.settingBinding(\.allowWatchHighRiskApprovals))

            Toggle("원격 Mac 시스템 암호 대체 입력 허용 (권장: 꺼짐)", isOn: model.settingBinding(\.allowRemoteSystemPasswordFallback))
        }
    }

    // MARK: 4. Capability Leases (Permanent & Active)

    private var leasesSection: some View {
        let permanentCount = model.activeLeases.filter(\.isPermanent).count
        return Section {
            HStack {
                LabeledContent("활성 에이전트 임대") {
                    Text(permanentCount > 0 ? "\(model.activeLeaseCount)건 (영구 \(permanentCount)건)" : "\(model.activeLeaseCount)건")
                        .foregroundStyle(permanentCount > 0 ? .red : .secondary)
                }
                Spacer()
                Button("모든 임대 즉시 폐기", role: .destructive) {
                    model.revokeAllLeases()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.activeLeaseCount == 0)
            }

            if model.activeLeases.isEmpty {
                Text("활성화된 에이전트 리스가 없습니다.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.activeLeases) { lease in
                    HStack(alignment: .top, spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                if lease.isPermanent {
                                    Label("영구 리스 · 만료 없음 · 무제한", systemImage: "infinity.circle.fill")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.red)
                                } else {
                                    Label("임시 리스 (\(lease.remainingUses ?? 0)회 남음)", systemImage: "clock.badge.checkmark")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                }
                                Text(lease.id.uuidString.prefix(8))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Text(lease.scopeSummary)
                                .font(.caption.monospaced())
                                .textSelection(.enabled)
                            HStack(spacing: 8) {
                                if let proc = lease.callerProcess, !proc.isEmpty {
                                    Text("호출: \(proc)")
                                }
                                Text("사용: \(lease.usedCount)회")
                                if let exp = lease.expiresAt {
                                    Text("만료: \(exp.formatted(date: .omitted, time: .shortened))")
                                }
                                if let reason = lease.reason, !reason.isEmpty {
                                    Text("사유: \(reason)")
                                }
                            }
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("폐기", role: .destructive) {
                            model.revokeLease(lease.id)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(.vertical, 2)
                }
            }
        } header: {
            Text("Capability Lease (에이전트 임대)")
        } footer: {
            Text("영구 리스는 KCSecretMac을 재시작해도 유지되며 평문 비밀 값은 저장되지 않습니다. 필요 없을 때 언제든 폐기할 수 있습니다.")
        }
    }

    // MARK: 5. Bridge

    private var bridgeSection: some View {
        Section {
            DisclosureGroup("macOS 키체인 브리지", isExpanded: $showBridgeAndLease) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("login.keychain-db 허용 목록 등록")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    HStack(spacing: 8) {
                        TextField("Vault 키 이름", text: $bridgeKeyName)
                            .textFieldStyle(.roundedBorder)
                        TextField("Service / Server", text: $bridgeService)
                            .textFieldStyle(.roundedBorder)
                    }
                    HStack(spacing: 8) {
                        TextField("Account", text: $bridgeAccount)
                            .textFieldStyle(.roundedBorder)
                        Picker("종류", selection: $bridgeClass) {
                            Text("Generic").tag("genp")
                            Text("Internet").tag("inet")
                        }
                        .labelsHidden()
                        .frame(width: 100)
                        Button("등록") {
                            model.enrollBridgeItem(
                                vaultKeyName: bridgeKeyName,
                                service: bridgeService,
                                account: bridgeAccount,
                                itemClass: bridgeClass
                            )
                            bridgeKeyName = ""; bridgeService = ""; bridgeAccount = ""
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(bridgeKeyName.isEmpty || bridgeService.isEmpty || bridgeAccount.isEmpty)
                    }

                    Button("키체인 변경 감지 및 E2EE 미러링") {
                        model.syncBridgeDrift()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    ForEach(model.bridgedItems, id: \.id) { item in
                        HStack {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(item.vaultKeyName).font(.callout.monospaced().bold())
                                Text("\(item.service) · \(item.account) (\(item.itemClass))")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("해제", role: .destructive) {
                                model.removeBridgeItem(item)
                            }
                            .buttonStyle(.borderless)
                        }
                    }
                }
                .padding(.top, 8)
            }
        }
    }

    // MARK: 5. Advanced (collapsed): Swiftail, manual QR, Passkey

    private var advancedSection: some View {
        Section {
            DisclosureGroup("고급 · Swiftail P2P · 수동 QR 페어링 · Passkey", isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 12) {
                    Text("같은 Apple 계정의 CloudKit 자동 동기화를 쓸 수 없을 때만 사용하세요.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    swiftailRow

                    Divider()

                    manualPairingBlock

                    if !model.passkeys.isEmpty {
                        Divider()
                        Text("등록된 웹 패스키").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        ForEach(model.passkeys, id: \.credentialID) { pk in
                            HStack {
                                Text(pk.label).font(.callout)
                                Spacer()
                                Text(pk.rpID).font(.caption2.monospaced()).foregroundStyle(.secondary)
                                Button(role: .destructive) {
                                    pendingDeletePasskey = pk
                                } label: {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                                .accessibilityLabel("\(pk.label) 패스키 삭제")
                            }
                        }
                    }
                }
                .padding(.top, 8)
            }
        }
    }

    private var swiftailRow: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label(
                    isSwiftailStopped ? "Swiftail P2P 대기 중" : "Swiftail P2P 실행 중",
                    systemImage: isSwiftailStopped ? "pause.circle" : "checkmark.circle.fill"
                )
                .font(.callout)
                .foregroundStyle(isSwiftailStopped ? Color.secondary : Color.green)
                Spacer()
                Button(isSwiftailStopped ? "Swiftail 시작" : "Swiftail 중지") {
                    model.toggleSwiftail()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            if let loginURL = model.swiftailSnapshot.loginURL {
                Link("원격 네트워크 로그인 열기", destination: loginURL)
                    .font(.caption)
            }
        }
    }

    private var manualPairingBlock: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    model.generatePairingInvite()
                } label: {
                    Label(
                        model.activePairingInvite == nil ? "수동 QR · 초대 링크 생성" : "초대 다시 만들기",
                        systemImage: "qrcode"
                    )
                }
                .buttonStyle(.bordered)

                if model.pairingLinkPreview != nil {
                    Button {
                        model.copyPairingLink()
                    } label: {
                        Label(
                            model.didCopyPairingLink ? "복사됨" : "초대 링크 복사",
                            systemImage: model.didCopyPairingLink ? "checkmark" : "doc.on.doc"
                        )
                    }
                    .buttonStyle(.bordered)
                }
            }

            if let qr = model.pairingQRImage, let sas = model.pairingSASCode, let invite = model.activePairingInvite {
                HStack(alignment: .top, spacing: 16) {
                    Image(decorative: qr, scale: 1.0)
                        .interpolation(.none)
                        .resizable()
                        .aspectRatio(1, contentMode: .fit)
                        .frame(width: 150, height: 150)
                        .padding(10)
                        .background(Color.white, in: RoundedRectangle(cornerRadius: 10))
                    VStack(alignment: .leading, spacing: 8) {
                        Text("이 Mac의 초대 상태").font(.caption).foregroundStyle(.secondary)
                        Text(sas).font(.title3.monospaced().bold()).textSelection(.enabled)
                        Text("대상 Mac: \(invite.hostDisplayName)").font(.caption2).foregroundStyle(.secondary)

                        if let pending = model.pendingManualPeer {
                            manualPeerConfirmation(pending)
                        } else {
                            manualPeerEntry
                        }
                    }
                }
            }
        }
    }

    private var manualPeerEntry: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                TextField("기기 이름", text: $peerDeviceName)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 110)
                TextField("상대 기기 P-256 공개키 (Base64)", text: $peerPublicKeyB64)
                    .textFieldStyle(.roundedBorder)
                Button("코드 확인") {
                    model.stageManualPeer(deviceName: peerDeviceName, rawPublicKey: peerPublicKeyB64)
                }
                .disabled(peerPublicKeyB64.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            Text("공개키를 입력하면 확인 코드가 먼저 표시됩니다. 상대 기기 화면의 코드와 같을 때만 등록하세요.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    /// The peer is *not* stored until the user confirms that both screens show the same code.
    private func manualPeerConfirmation(_ pending: PendingManualPeer) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("\(pending.deviceName) · \(pending.classLabel)", systemImage: PairedDeviceDisplay.systemImage(forDeviceName: pending.deviceName))
                .font(.callout.weight(.semibold))
            Text("상대 기기에 표시된 6자리 코드와 비교하세요")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(pending.formattedSASCode)
                .font(.system(size: 28, weight: .bold, design: .monospaced))
                .textSelection(.enabled)
                .accessibilityLabel("확인 코드 \(pending.formattedSASCode.replacingOccurrences(of: " ", with: ", "))")
            HStack(spacing: 8) {
                Button {
                    model.confirmManualPeer()
                    peerPublicKeyB64 = ""
                } label: {
                    Label("코드 일치 · 기기 등록", systemImage: "checkmark.shield.fill")
                }
                .buttonStyle(.borderedProminent)

                Button("취소") {
                    model.cancelManualPeer()
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)
            }
            Text("코드가 다르면 취소하세요. 다른 기기가 가로채고 있을 수 있습니다.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(10)
        .background(Color.accentColor.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
    }
}
