import KcSecretDomain
import RFBKit
import SwiftUI

/// Fullscreen remote Mac session view hosting the Metal viewport, status HUD, error/reconnect
/// overlays, and the compact on-screen modifier bar.
struct VNCSessionView: View {
    @State private var session: VNCSessionController
    @State private var isToolbarHidden = false
    let onClose: () -> Void

    init(
        profile: RemoteHostProfile,
        passwordProvider: @escaping @MainActor (RemoteHostProfile) async throws -> String,
        onConnected: @escaping @MainActor (UUID) -> Void,
        onClose: @escaping () -> Void
    ) {
        self._session = State(
            initialValue: VNCSessionController(
                profile: profile,
                passwordProvider: passwordProvider,
                onConnected: onConnected
            )
        )
        self.onClose = onClose
    }

    var body: some View {
        ZStack {
            Color(red: 0.06, green: 0.06, blue: 0.08)
                .ignoresSafeArea()

            VNCViewportView(session: session)
                .ignoresSafeArea()

            statusOverlay

            VStack {
                topStatusBar
                Spacer()
                if !isToolbarHidden {
                    VNCModifierBar(session: session) {
                        session.disconnect()
                        onClose()
                    }
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
        }
        .statusBarHidden(true)
        .persistentSystemOverlays(.hidden)
        .onAppear {
            session.connect()
        }
        .onDisappear {
            session.disconnect()
        }
    }

    private var topStatusBar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(statusDotColor)
                    .frame(width: 9, height: 9)
                Text(session.profile.displayTitle)
                    .font(.subheadline.weight(.semibold))
                Text("•")
                    .foregroundStyle(.secondary)
                Text(session.statusLabel)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(.ultraThinMaterial)
            .clipShape(Capsule())

            if let notice = session.lastClipboardNotice {
                Label(notice, systemImage: "doc.on.clipboard.fill")
                    .font(.caption.weight(.medium))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(.ultraThinMaterial)
                    .clipShape(Capsule())
                    .transition(.opacity)
            }

            Spacer()

            Button {
                withAnimation(.easeInOut(duration: 0.2)) {
                    isToolbarHidden.toggle()
                }
            } label: {
                Image(systemName: isToolbarHidden ? "chevron.up.circle.fill" : "chevron.down.circle.fill")
                    .font(.title3)
                    .padding(6)
                    .background(.ultraThinMaterial)
                    .clipShape(Circle())
            }
            .accessibilityLabel(isToolbarHidden ? "Show control bar" : "Hide control bar")
        }
        .padding(.horizontal, 16)
        .padding(.top, 12)
    }

    @ViewBuilder
    private var statusOverlay: some View {
        switch session.connectionState {
        case .connecting, .authenticating:
            VStack(spacing: 14) {
                ProgressView()
                    .controlSize(.large)
                Text(session.statusLabel)
                    .font(.headline)
                Button("Cancel") {
                    session.disconnect()
                    onClose()
                }
                .buttonStyle(.bordered)
            }
            .padding(28)
            .background(.regularMaterial)
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))

        case .failed(let message):
            VStack(spacing: 14) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.orange)
                Text("Connection Failed")
                    .font(.headline)
                Text(message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
                HStack(spacing: 12) {
                    Button("Back to Hosts") {
                        session.disconnect()
                        onClose()
                    }
                    .buttonStyle(.bordered)
                    Button("Reconnect") {
                        session.connect()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(28)
            .background(.regularMaterial)
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))

        case .disconnected:
            VStack(spacing: 14) {
                Image(systemName: "bolt.slash.fill")
                    .font(.largeTitle)
                    .foregroundStyle(.secondary)
                Text("Session Disconnected")
                    .font(.headline)
                HStack(spacing: 12) {
                    Button("Back to Hosts") {
                        onClose()
                    }
                    .buttonStyle(.bordered)
                    Button("Reconnect") {
                        session.connect()
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(28)
            .background(.regularMaterial)
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))

        case .connected:
            EmptyView()
        }
    }

    private var statusDotColor: Color {
        switch session.connectionState {
        case .connected: return .green
        case .connecting, .authenticating: return .yellow
        case .failed: return .red
        case .disconnected: return .gray
        }
    }
}
