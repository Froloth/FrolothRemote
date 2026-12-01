# kc-secret v2 UX 병목 분석 및 아키텍처·보안 설계안

> **문서 상태**: Approved v1 (오너 확정 정책 반영 완료 — Phase 1 구현 기준)
> **대상 저장소**: `kc-secret` (`v0.1.0` → `v2.0.0`, MIT OSS)
> **비전**: *"내 시스템 암호만 알면 뭐든 — 로컬이든 원격이든, 터미널이든 Mac이든 iPhone이든 쉽고 빠르고 편하고 안전한 보안 정보 전달·보관 서비스"*

---

## 1. 현재 `kc-secret` v0.1.0 코드베이스 및 UX 병목 감사

### 1.1 저장소 구조 및 모듈 현황

v0.1.0은 외부 의존성이 전혀 없는 순수 Apple SDK 기반 Swift 6.0 패키지(`Package.swift`: `.macOS(.v14)` 전용)로 구성되어 있습니다.

| 구성 요소 | 경로 | LOC | 역할 |
|---|---|---:|---|
| 진입점 | `Sources/kc-secret/main.swift` | 6 | `AppRunner().run(arguments:)` 실행 |
| CLI 파서 | `Sources/KcSecretCore/Command.swift` | 787 | 10개 서브커맨드 파싱, `argv` 비밀 및 `--stdin` 차단 |
| 실행 오케스트레이터 | `Sources/KcSecretCore/AppRunner.swift` | 577 | 프로토콜 DI 기반 명령 라우팅 및 정책 집행 |
| Keychain 저장소 | `Sources/KcSecretCore/SecretStore.swift` | 233 | `SecItem*` 기반 일반 비밀 CRUD (`io.kc-secret.cli`) |
| 보존 정책 | `Sources/KcSecretCore/SecretPolicy.swift` | 41 | `expiresAt` / `oneTime` 정책을 `kSecAttrComment` JSON으로 인코딩 |
| 프로세스 실행기 | `Sources/KcSecretCore/ProcessExecutor.swift` | 328 | `posix_spawnp` + env/FD/stdin 주입 + `memset_s` 제로화 |
| 출력 마스킹 | `Sources/KcSecretCore/SecretRedactor.swift` | 139 | 바이트 단위 스트리밍 `[REDACTED]` 필터 (`StreamRedactor`) |
| 원격 핸드오프 서버 | `Sources/KcSecretCore/RemoteHandoffServer.swift` | 394 | `127.0.0.1` HTTP/1.1 소켓 서버 + `cloudflared` 터널 래퍼 |
| 원격 세션 상태머신 | `Sources/KcSecretCore/RemoteHandoffSession.swift` | 498 | 1회성 URL 토큰, CSRF, TOTP 검증, 5회 실패 burn, HTML 폼 |
| TOTP 인증 | `Sources/KcSecretCore/TOTPAuth.swift` | 331 | RFC 6238 TOTP + `<service>.auth` 분리 Keychain 저장소 |
| 로컬 입력/프롬프트 | `SecretInputProvider.swift`, `SecurePromptProvider.swift`, `ClipboardProvider.swift`, `Validation.swift` | 205 | `readpassphrase` TTY, `NSAlert`+`NSSecureTextField`, 클립보드, 키 검증 |
| 테스트 | `Tests/KcSecretCoreTests/*.swift` (7개 파일) | 1,416 | 파서, 러너, 리댁터, 프로세스 실행기, 원격 핸드오프 단위 테스트 |

### 1.2 반드시 계승해야 할 v0.1.0 보안 불변식

1. **에이전트 컨텍스트 비밀 비노출**: `argv` 비밀 전달 차단, 비대화형 파이프 입력 차단, stdout/stderr 원문 미출력(10자 이하 `***`, 초과 시 `prefix(4)...suffix(4)` 마스킹).
2. **실시간 출력 필터링**: `RedactingProcessExecutor`의 `posix_spawnp` + `POSIX_SPAWN_CLOEXEC_DEFAULT` + `StreamRedactor`로 청크 경계를 가로지르는 비밀 유출도 `[REDACTED]` 치환.
3. **디스크 미기록·메모리 제로화**: 비밀을 임시 파일에 쓰지 않고 익명 파이프 FD(`--fd`)·stdin·env로만 주입하며, `cEnv`와 `readpassphrase` 버퍼를 `memset_s`로 즉시 소거.
4. **TTL 및 1회성 정책 집행**: `handleRun`에서 만료 키 자동 삭제, `--once` 키는 자식 프로세스 `spawn` 직전에 선삭제.
5. **인증 시드/마스터키 격리**: 인증 자료는 일반 비밀 저장소와 분리되어 `list`나 `run` 경로에서 절대 읽히지 않음.
6. **원격 엔드포인트 방어선**: `127.0.0.1` 바인딩 강제, 외부 `http://` 거부, `Sec-Fetch-Site: cross-site` 차단, `Cache-Control: no-store`·`CSP`·`X-Frame-Options: DENY`, 5회 실패 시 세션 영구 폐기(`burned`).

### 1.3 핵심 UX 병목 요약

1. **TOTP 별도 설정 및 매번 6자리 코드 입력**: 초기 등록과 매 요청 입력 마찰.
2. **수동 터널 구성 및 일회성 URL 전달**: `--tunnel tailscale` 미구현, `cloudflared` 외부 의존성 및 링크 복사 마찰.
3. **실시간 승인 UX 부재 & 거친 로컬 모달**: `kc-secret run` 승인 게이트 부재, CLI 프로세스 내 `NSAlert` 포커스 탈취.
4. **보관소 탐색·검색 UI 부재 & 키 이름 제약**: 텍스트 목록만 존재, 태그/메모/감사로그 부재.
5. **모바일(iPhone) 경험 단절**: macOS 전용 패키지, iOS 네이티브 앱 부재.
6. **Legacy Keychain ACL 팝업 & 메타데이터 과다 접근**: CLI 재빌드 시 팝업 반복, `metadata()`의 `kSecReturnData: true` 포함.

---

## 2. 오너 확정 정책 (최종)

Phase 1~4 구현의 기준이 되는 4가지 확정 정책입니다.

| # | 항목 | 확정 정책 | Phase 1 반영 사항 |
|---|---|---|---|
| **1** | **Mac ↔ iPhone 원격 연결 & 동기화** | **하이브리드 (Swiftail 기본 + CloudKit 선택)**: 인프로세스 `oozoofrog/Swiftail` (WireGuard+DERP+MagicDNS, `SwiftailPairing`, `SwiftailCertificates`, `SwiftailLoopback`)을 OSS 기본 Transport로 채택(외부 `tailscale` CLI / `cloudflared` 불필요) + CloudKit E2EE·푸시 선택 Sync 모듈 | `Package.swift` 최소 플랫폼 `macOS 15+ / iOS 18+` 정렬, `KcSecretProtocol`에 `TransportProvider`(`swiftailInProcess`), `TailnetPeerIdentity`, `SwiftailTransportConfiguration`, `SyncProvider` 분리 |
| **2** | **원격 macOS 시스템 암호 폴백** | **기본 OFF / 설정에서 원클릭 ON** (Passkey·iPhone 기기 키 우선) | `RemoteSecuritySettings.allowRemoteSystemPasswordFallback = false` 기본값 확정 |
| **3** | **기존 TOTP 인증 (`auth init`)** | **v2에서 Deprecated 후 제거 방향** (Passkey·iPhone 기기 키·macOS 시스템 암호로 일원화) | Phase 1에서는 v0.1 회귀를 유지하면서 `auth` 명령에 deprecation 안내 및 `doctor` 경고 추가 |
| **4** | **로컬 Mac `kc-secret run` 승인 정책** | **키별 정책 + 단기 세션 캐시(일반 키 5분, `--once`/`.strict` 매번 승인) + 원격(iPhone Face ID/Passkey) 잠금 해제·실행 승인 지원** | `ApprovalAuthorizer` / `UnlockCoordinator` / `SessionApprovalCache` / `RemoteApprovalChannel` 양방향 플러그인 구조 구현 |

---

## 3. 목표 아키텍처 (Monorepo & SwiftPM 코어 공유)

### 3.1 전체 시스템 토폴로지

```mermaid
flowchart TB
    subgraph Mac["macOS (사용자 Mac)"]
        Agent["AI Agent / Terminal"] -->|"kc-secret run / request / list"| CLI["kc-secret CLI"]
        CLI <-->|"Unix Domain Socket (0600, LOCAL_PEERPID 검증)"| Daemon["KCSecretMac App (메뉴바 UI + 로컬 IPC 브리지)"]
        Daemon -->|"Touch ID / Watch / 시스템 암호"| LA["LocalAuthentication / OpenDirectory"]
        Daemon -->|"마스터키 (Data Protection Keychain)"| DPKeychain["macOS Data Protection Keychain"]
        Daemon -->|"암호화 Vault + 감사 로그"| Vault["Encrypted Vault (Envelope AES-256-GCM)"]
        CLI -->|"posix_spawnp + StreamRedactor [REDACTED]"| Child["Child Process (env / FD / stdin)"]
    end

    subgraph Transport["원격 연결 & 동기화 계층 (Pluggable)"]
        Swiftail["기본: Swiftail 인프로세스 Tailnet (WireGuard+DERP+MagicDNS, SwiftailPairing, SwiftailCertificates ts.net TLS, SwiftailLoopback)"]
        CloudKit["(선택) CloudKit Private DB (E2EE Blob) + Push"]
    end

    subgraph Mobile["iPhone / 원격 클라이언트"]
        iOSApp["KCSecretIOS 네이티브 앱 (Face ID + Secure Enclave Key + Swiftail)"]
        Web["원격 브라우저 (WebAuthn Passkey on ts.net HTTPS + 시스템 암호 폴백)"]
    end

    Daemon <--> Swiftail
    Daemon <--> CloudKit
    Swiftail <--> iOSApp
    Swiftail <--> Web
    CloudKit <--> iOSApp
```

### 3.2 SwiftPM 멀티플랫폼 모듈 구조

`Package.swift`는 Swiftail(`https://github.com/oozoofrog/Swiftail`, `.upToNextMinor(from: "0.1.2")`) 연동에 맞춰 `.macOS(.v15)` 및 `.iOS(.v18)`을 선언하며 공유 코어 4개 모듈은 UIKit/AppKit 무의존으로 유지합니다.

- **`KcSecretDomain`** (macOS + iOS): `SecretPolicy(expiresAt, oneTime, authLevel)`, `SecretRecordMetadata`, `SecretMetadata`, `KeyNameValidator`, `maskSecret`, `SecretRedactor`, `StreamRedactor`.
- **`KcSecretCrypto`** (macOS + iOS): `EnvelopeCrypto` (항목별 랜덤 256-bit DEK + AES-256-GCM + AAD 바인딩), `E2EEChannelCrypto` (X25519 + HKDF-SHA256 + AES-256-GCM), `MemoryZeroizer` (`memset_s`), 원격 인증 프리미티브, `TOTPAuth` (Deprecated).
- **`KcSecretStorage`** (macOS + iOS): `MasterKeyStore` / `KeychainMasterKeyStore`, `EncryptedVaultStore` (메타데이터/암호문 완전 분리 — `metadata()`/`list`/`status` 비복호화 보장), `KeychainSecretStore` (v0.1 호환, `metadata()` `kSecReturnData` 제거), `MigratingSecretStore` (v0.1 읽기 폴백 + 마이그레이션).
- **`KcSecretProtocol`** (macOS + iOS): `ApprovalRequest`, `ApprovalDecision`, `LocalAuthenticator`, `RemoteApprovalChannel`, `SessionApprovalCache`, `UnlockCoordinator`, `TransportProvider`, `SyncProvider`, `RemoteSecuritySettings`, IPC JSON-RPC 스키마.
- **`KcSecretMacRuntime`** (macOS): `RedactingProcessExecutor`, `SystemLocalAuthenticator` (`LAPolicy.deviceOwnerAuthentication`), `StandardSecretInputProvider`, `NativeSecurePromptProvider`, `PasteboardClipboard`.
- **`KcSecretCore`** (macOS CLI 호환 우산 모듈): 공유 모듈 re-export + `CLIParser`, `AppRunner`, `RemoteHandoffSession`, `RemoteHandoffServer`.

---

## 4. 인증·보안 모델 요약

### 4.1 로컬 + 원격 양방향 승인/해제 (`UnlockCoordinator`)
- **로컬 Mac**: `LAPolicy.deviceOwnerAuthentication` (Touch ID → Apple Watch → macOS 시스템 암호 자동 폴백).
- **원격 iPhone 해제**: 로컬 Mac이 잠겨 있거나 원격 승인이 요청된 경우 `RemoteApprovalChannel`을 통해 iPhone Face ID(Secure Enclave P-256 기기 키) 또는 WebAuthn Passkey로 잠금 해제 및 실행 승인.
- **세션 캐시 & 배치 승인**: 다중 키 `run` 요청은 단일 `ApprovalRequest`로 묶어 1회 인증. `.standard` 키는 5분(`300s`) 세션 캐시 허용, `--once` 및 `.strict` 키는 캐시를 우회하고 매번 재인증 강제.

### 4.2 원격 Passkey + iPhone Secure Enclave 기기 키 + 시스템 암호 폴백 (Swiftail 기반)
- **인프로세스 Tailnet 전송 (`Swiftail`)**: 외부 `tailscale` CLI, Go 데몬, `cloudflared` 설치 없이 `KCSecretMac`과 `KCSecretIOS` 앱 내부에서 `TailnetNode`로 직접 WireGuard+DERP+MagicDNS 연결을 수립하고, `whoIs`로 상대 tailnet 피어 신원을 검증합니다. 기존 루프백 핸드오프 서버는 `SwiftailLoopback`으로 브리지할 수 있습니다.
- **iPhone 네이티브 앱 (Track 1)**: `SwiftailPairing`의 QR/링크 페어링(1회용 auth key 발급)과 Secure Enclave P-256 기기 키 페어링을 결합해 도메인·AASA 없이 Face ID 원탭 승인을 제공합니다.
- **원격 브라우저 (Track 2)**: `SwiftailCertificates`가 `ts.net` 도메인에 대한 ACME DNS-01 TLS 인증서를 자동 발급·갱신하므로, 원격 Safari/브라우저에서 WebAuthn Passkey에 필요한 고정 HTTPS 도메인 요건을 외부 설정 없이 충족합니다.
- **원격 macOS 시스템 암호 폴백**: **기본 OFF** (설정에서 원클릭 ON). 활성화 시 URL `#fragment` 공개키 핀닝 E2EE + `OpenDirectory`(`ODRecord.verifyPassword`) + 지수 백오프 + 5회 연속 실패 15분 전역 잠금 + 감사 로그 강제.
- **TOTP (`kc-secret auth init`)**: Deprecated → v2.x에서 완전 제거 예정.

---

## 5. 에이전트 친화적 보안 계약 (Agent-First Security Contract)

`kc-secret` v2는 **"처음부터 에이전트 친화적이면서 보안을 동시 보장"**하는 것을 1급 설계 축으로 삼습니다. AI 코딩 에이전트가 사람용 텍스트를 정규식으로 파싱하거나 사용자에게 채팅창 비밀 붙여넣기를 요구하지 않고도, 안전하고 결정적으로 상호작용할 수 있도록 아래 계약을 정의합니다.

### 5.1 구조화 JSON 출력 (`--json`) 및 `next_action` 힌트
- 모든 조회·진단·마이그레이션·원격 명령(`list --json`, `status <KEY> --json`, `doctor --json`, `migrate --json`, `remote-request --json`)은 일관된 JSON 스키마를 반환합니다.
- 실패 시 반드시 `ok: false`, 기계 판독 가능한 `error` 코드, 그리고 에이전트가 즉시 실행하거나 사용자에게 안내할 수 있는 `next_action` 힌트를 포함합니다.
  ```json
  {"error":"missing_secret","key":"OPENAI_API_KEY","message":"Key not found","next_action":"kc-secret request OPENAI_API_KEY --gui","ok":false}
  ```
- **불변식**: 어떤 JSON 응답·오류·진단·승인 이벤트에도 비밀 원문은 **단 1바이트도 포함되지 않습니다**(키 이름, 마스킹 프리뷰, 바이트 길이, 정책, 인증 수단 메타데이터만 허용).

### 5.2 결정적 종료 코드 (Deterministic Exit Codes)

| Exit Code | 심볼 (`AgentExitCode`) | 의미 | 에이전트 권장 다음 행동 (`next_action`) |
|---:|---|---|---|
| `0` | `ok` | 정상 완료 | 결과 소비 |
| `1` | `generalError` | 일반/하위 호환 오류 | 에러 메시지 확인 |
| `2` | `invalidUsage` | 잘못된 인자/키 이름/`argv` 비밀 차단 | CLI 사용법 교정 |
| `3` | `missingSecret` | 요청한 키가 없음 (`--json` 모드) | `kc-secret request <KEY> --gui` 또는 원격 요청 |
| `4` | `secretExpired` | 키가 TTL 만료로 자동 삭제됨 (`--json` 모드) | 새 비밀 재요청 |
| `5` | `approvalDenied` | 오너가 Touch ID/iPhone 승인을 거절함 | 작업 중단 및 오너에게 보고 |
| `6` | `approvalTimeout` | 승인 대기 시간 초과 | 재시도 여부 확인 |
| `7` | `authUnavailable` | 로컬/원격 승인 채널 미구성 또는 Vault 잠금 | `kc-secret doctor --json`으로 상태 진단 |
| `8` | `daemonUnavailable` | (Phase 2+) Mac 메뉴바 IPC 데몬 미실행 | 메뉴바 앱 실행 또는 standalone 폴백 |

### 5.3 비차단·투명한 승인 흐름 (Agent ↔ Mac / iPhone)
- `run` / `request` 승인 대기 시 구조화된 메타데이터 이벤트(`approval_pending` → `approval_granted` / `approval_denied` / `approval_timeout`)를 발행합니다(비밀 원문 0바이트).
- Mac 메뉴바 팝오버 및 iPhone 승인 카드에는 **호출자 컨텍스트(에이전트/프로세스명, 실행 명령, 작업 경로, 요청 키, `strict`/`once` 정책)**를 명시하여 오너가 안심하고 원탭 승인할 수 있게 합니다.

### 5.4 에이전트 자동 발견 및 온보딩
- 저장소에 번들 `SKILL.md`(에이전트용 `kc-secret` 사용 가이드: 채팅창 비밀 입력 금지, `doctor --json` → `status --json` → `request --gui` / `run` 표준 흐름)를 제공하고, Phase 2+에서 선택적 MCP 서버 래퍼(메타데이터 조회·승인 요청만 노출, 비밀 원문 반환 API 원천 배제)로 확장할 수 있는 구조를 유지합니다.

---

## 6. 단계별 구현 로드맵 (Phase 1 ~ Phase 4)

- **Phase 1 (현재 구현)**: 멀티플랫폼 SwiftPM 코어 분리(`macOS 15+ / iOS 18+`, Swiftail 호환 `TransportProvider` 추상화) + 암호화 Vault(Envelope AES-256-GCM) 및 v0.1 마이그레이션 + `LocalAuthentication` & 원격 iPhone 해제 확장 가능 `UnlockCoordinator` + `kc-secret doctor` / `kc-secret migrate` + TOTP deprecation 안내.
- **Phase 2**: `KCSecretMac` SwiftUI 메뉴바 앱 + Unix Domain Socket IPC 브리지 + Data Protection Keychain 단일 소유 + `Swiftail` 인프로세스 노드 기본 통합 + 에이전트 요청 실시간 Touch ID 원탭 승인 UX.
- **Phase 3**: `SwiftailCertificates` (`ts.net` ACME DNS-01 TLS) + `SwiftailLoopback` 기반 WebAuthn Passkey 등록/검증 + `#fragment` E2EE 원격 웹 UI + `OpenDirectory` 원격 시스템 암호 폴백(기본 OFF, 브루트포스 방어).
- **Phase 4**: `KCSecretIOS` 네이티브 앱 + `SwiftailPairing` QR/링크 & Secure Enclave 기기 페어링 + 선택적 `CloudKitSyncProvider`(E2EE Blob 동기화 + 푸시 알림) + OSS 클린 빌드 점검.
