import RFBKit
import SwiftUI

/// Compact iPadOS on-screen modifier and utility bar positioned along the bottom edge of the VNC session.
struct VNCModifierBar: View {
    @Bindable var session: VNCSessionController
    let onDisconnect: () -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                // Sticky Modifier Keys
                Group {
                    modifierButton("⌘ Cmd", modifier: .command)
                    modifierButton("⌥ Opt", modifier: .option)
                    modifierButton("⌃ Ctrl", modifier: .control)
                    modifierButton("⇧ Shift", modifier: .shift)
                }

                Divider()
                    .frame(height: 22)
                    .overlay(Color.white.opacity(0.25))

                // Special & Arrow Keys
                Group {
                    keyButton("Esc", keySym: RFBKeySym.escape)
                    keyButton("Tab", keySym: RFBKeySym.tab)
                    keyButton("⌫", keySym: RFBKeySym.backSpace)
                    keyButton("←", keySym: RFBKeySym.left)
                    keyButton("↑", keySym: RFBKeySym.up)
                    keyButton("↓", keySym: RFBKeySym.down)
                    keyButton("→", keySym: RFBKeySym.right)
                }

                Divider()
                    .frame(height: 22)
                    .overlay(Color.white.opacity(0.25))

                // Input Mode, Keyboard, Zoom, Clipboard, Disconnect
                Button {
                    session.inputMode = session.inputMode == .trackpad ? .directTouch : .trackpad
                } label: {
                    Label(session.inputMode.label, systemImage: session.inputMode.systemImage)
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: session.inputMode == .directTouch))

                Button {
                    session.isSoftwareKeyboardVisible.toggle()
                } label: {
                    Image(systemName: session.isSoftwareKeyboardVisible ? "keyboard.chevron.compact.down" : "keyboard")
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: session.isSoftwareKeyboardVisible))
                .accessibilityLabel("Toggle on-screen keyboard")

                if session.renderer.transform.zoomScale > 1.02 {
                    Button {
                        session.resetZoom()
                    } label: {
                        Label("Fit", systemImage: "arrow.down.right.and.arrow.up.left")
                            .font(.subheadline.weight(.medium))
                    }
                    .buttonStyle(VNCBarButtonStyle(isActive: false))
                }

                Button {
                    session.pushLocalClipboardToRemote()
                } label: {
                    Label("Clipboard", systemImage: "doc.on.clipboard")
                        .font(.subheadline.weight(.medium))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: false))

                Button(role: .destructive) {
                    onDisconnect()
                } label: {
                    Label("Disconnect", systemImage: "xmark.circle.fill")
                        .font(.subheadline.weight(.semibold))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: false, isDestructive: true))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
        .background(.ultraThinMaterial)
        .clipShape(Capsule())
        .overlay(
            Capsule()
                .strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
        )
        .shadow(color: .black.opacity(0.35), radius: 12, y: 4)
        .padding(.horizontal, 16)
        .padding(.bottom, 10)
    }

    private func modifierButton(_ title: String, modifier: StickyModifiers) -> some View {
        Button(title) {
            session.toggleModifier(modifier)
        }
        .font(.subheadline.weight(.medium))
        .buttonStyle(VNCBarButtonStyle(isActive: session.stickyModifiers.contains(modifier)))
    }

    private func keyButton(_ title: String, keySym: UInt32) -> some View {
        Button(title) {
            session.tapKey(keySym: keySym)
        }
        .font(.subheadline.monospaced().weight(.medium))
        .buttonStyle(VNCBarButtonStyle(isActive: false))
    }
}

private struct VNCBarButtonStyle: ButtonStyle {
    let isActive: Bool
    var isDestructive: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .foregroundStyle(foregroundColor)
            .background(backgroundColor(pressed: configuration.isPressed))
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    private var foregroundColor: Color {
        if isDestructive { return .red }
        return isActive ? .white : .primary
    }

    private func backgroundColor(pressed: Bool) -> Color {
        if isDestructive {
            return Color.red.opacity(pressed ? 0.28 : 0.14)
        }
        if isActive {
            return Color.accentColor.opacity(pressed ? 0.8 : 1.0)
        }
        return Color.primary.opacity(pressed ? 0.18 : 0.08)
    }
}
