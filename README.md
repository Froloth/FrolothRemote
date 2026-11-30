# kc-secret

T3 Code(`pingdotgg/t3code`)의 보안 정보 전달(`request_secret` / secure input) 패턴을 따르는 범용 macOS Keychain 기반 비밀 핸드오프 CLI입니다.  
AI 에이전트가 비밀 원문을 보거나 로그·대화 기록·임시 파일·프로세스 인자(`argv`)에 남기지 않고도 안전하게 로컬 CLI·명령에 중요 정보를 전달할 수 있습니다.

## T3 보안 정보 전달 패턴과의 대응

| T3 Code (`request_secret`) 패턴 | `kc-secret` 구현 |
| --- | --- |
| 에이전트가 채팅창에 비밀 붙여넣기를 요구하지 않고 **사용자 전용 보안 입력 UI**를 띄움 | `kc-secret request <KEY> --gui --reason "..."` (`AppKit` `NSAlert` + `NSSecureTextField`) 또는 대화형 에코 비활성 TTY(`readpassphrase` `RPP_ECHO_OFF`) |
| 비대화형 파이프·우회 입력 차단 | `set` / `request`에서 비-TTY 파이프 입력과 `--stdin` 플래그를 원천 차단 (종료 코드 `1`/`2`) |
| 비밀 원문을 대화 기록·로그·`argv`에 남기지 않음 | CLI 인자 비밀 전달 금지, 출력은 마스킹 프리뷰(`***` 또는 `앞4...뒤4`)와 바이트 길이만 출력 |
| 스코프 격리 및 만료(TTL)·일회성 핸드오프 | `--ttl <SECONDS>` 만료 자동 파기 및 `--once` 1회 전달 즉시 삭제 (`kSecAttrComment` 메타데이터) |
| 실행 경계 직접 주입 + 출력 유출 방지 | `kc-secret run`에서 env(`--secret`/`--env`), 익명 파이프 FD(`--fd`, 임시 파일 없음), stdin(`--stdin-secret`) 주입 + **실시간 stdout/stderr `[REDACTED]` 스트리밍 마스킹** |

## 보안 모델 (절대 불변 조건)

1. **에이전트 비노출**: 비밀 원문은 stdout/stderr/로그/프로세스 인자(`argv`)/임시 파일에 평문으로 노출되지 않습니다.
2. **실시간 출력 Redaction**: `kc-secret run`은 `posix_spawnp`로 하위 프로세스를 실행하고 stdout/stderr를 청크 경계 분할에 안전한 `StreamRedactor`로 실시간 필터링해, 하위 프로세스가 실수로 비밀을 출력하더라도 `[REDACTED]`로 치환합니다.
3. **사용자 전용 입력/승인**: 오너가 직접 터미널 TTY(에코 비활성 + 입력 버퍼 `memset_s` 제로화) 또는 네이티브 macOS 보안 입력 창(`--gui`, `NSSecureTextField`)으로만 비밀을 입력합니다. 비-TTY 파이프 입력은 차단됩니다.
4. **전용 Keychain 네임스페이스 격리**: Apple `Security` 프레임워크를 직접 호출하며, 전용 서비스 `dev.oozoofrog.kc-secret` (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, iCloud 미동기화)만 접근합니다. 다른 앱·iCloud·자격 증명 파일은 절대 조회하지 않습니다.
5. **디스크 흔적 없는 전달**: `--fd`는 익명 파이프(`pipe()`)와 `POSIX_SPAWN_CLOEXEC_DEFAULT` + `posix_spawn_file_actions_addinherit_np`를 사용해 임시 파일 없이 읽기 전용 FD만 자식 프로세스에 상속합니다.

## 요구 사항

- macOS 14+
- Swift 6.0+ 툴체인

## 빌드 및 설치

```sh
swift test
swift build -c release
mkdir -p ~/.local/bin
ln -sf "$(pwd)/.build/release/kc-secret" ~/.local/bin/kc-secret
kc-secret --help
```

`~/.local/bin`이 `PATH`에 포함되어 있어야 합니다.

## 사용법

### 1. 사용자 전용 보안 입력으로 비밀 등록 (`request` / `set`)

```sh
# 네이티브 macOS 보안 입력 창(NSSecureTextField)으로 등록 — 에이전트가 호출해도 오너만 직접 입력 가능
kc-secret request OPENAI_API_KEY --gui --reason "로컬 테스트 실행용"

# 만료 시간(TTL) 및 일회성(--once) 핸드오프 비밀 등록
kc-secret request DEPLOY_TOKEN --gui --ttl 300 --once --reason "1회 배포용"

# 터미널 TTY에서 에코 비활성 입력
kc-secret set GEMINI_API_KEY
```

### 2. 클립보드에서 가져오기 (`import-clipboard`)

```sh
kc-secret import-clipboard GEMINI_API_KEY --prefix AIza
# Saved GEMINI_API_KEY to macOS Keychain (AIza...tNsg, 39 bytes). Clipboard cleared.
```

### 3. 범용 보안 전달 실행 (`run`)

하위 프로세스가 실수로 비밀을 stdout/stderr에 출력해도 실시간 `[REDACTED]`로 마스킹됩니다.

```sh
# 키 이름과 다른 환경변수로 매핑 주입
kc-secret run --secret MY_API_KEY --env API_TOKEN -- your-cli --flag
kc-secret run --env API_TOKEN=MY_API_KEY -- your-cli --flag

# 기존 호환 형식 (-k / --key / --keys)
kc-secret run -k GEMINI_API_KEY -- swift test
kc-secret run --keys OPENAI_API_KEY,ANTHROPIC_API_KEY -- npm test

# 임시 파일 없이 익명 파이프 FD로 주입 (/dev/fd/$SECRET_FD)
kc-secret run --fd SECRET_FD=MY_TOKEN -- sh -c 'my-tool --token-file "/dev/fd/$SECRET_FD"'

# stdin 파이프로 비밀 직접 주입
kc-secret run --stdin-secret MY_TOKEN -- my-tool --token-stdin
```

### 4. `hn-cli` 등 로컬 CLI와의 연동 예시

`hn-cli`는 자체 Keychain 세션(`hn-cli login`)을 사용하며, `kc-secret`과 함께 쓰면 에이전트가 비밀을 전혀 보지 않고도 외부 API 키·보조 토큰을 결합해 자동화할 수 있습니다.

```sh
# 1) 오너가 네이티브 보안 창으로 1회성/단기 토큰 등록
kc-secret request HN_WEBHOOK_SECRET --gui --ttl 600 --reason "hn-cli 제출 후 알림 전송"

# 2) 에이전트가 비밀 원문 없이 hn-cli 및 보조 도구 실행 (출력 자동 [REDACTED])
kc-secret run --secret HN_WEBHOOK_SECRET --env WEBHOOK_SECRET -- \
  sh -c 'hn-cli status --json && curl -fsS -H "X-Secret: $WEBHOOK_SECRET" https://example.internal/hook'
```

### 5. 조회·목록·삭제 (`status` / `list` / `delete`)

```sh
kc-secret status GEMINI_API_KEY
kc-secret list
kc-secret delete GEMINI_API_KEY
```

- `list`는 `kSecReturnData`를 생략해 비밀 본문에 접근하지 않고 키 이름·수정 시각·정책 태그(`[once]`, `[expires=...]`)만 출력합니다.
- 키 이름 및 환경변수 이름은 `^[A-Za-z_][A-Za-z0-9_]*$`만 허용합니다(위반 시 종료 코드 `2`).
