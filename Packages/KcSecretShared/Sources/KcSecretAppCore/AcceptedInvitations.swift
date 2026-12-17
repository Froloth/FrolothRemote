import Foundation
import KcSecretProtocol

/// Invitations live only in the app process. A local, committed acknowledgement
/// may launch once. The user can reopen the same link until its own deadline.
public struct AcceptedInvitations: Sendable {
    public struct Entry: Identifiable, Equatable, Sendable {
        public let id: UUID
        public let invitation: RemoteInvitation
    }

    public private(set) var entries: [Entry] = []
    private var pending: (id: UUID, deadline: Date)?
    public init() {}

    /// Never infer approval from a disappearing inbox card. Another phone can
    /// answer first, or a remote cancellation can remove the request.
    public mutating func record(
        _ envelope: ApprovalRelayEnvelope, localDeviceID: UUID, action: RemoteApprovalAction,
        committed: Bool, now: Date = Date()
    ) {
        prune(at: now)
        let request = envelope.request
        guard committed, action == .approve,
              request.domain == RemoteInvitation.subject,
              RelayInboxPolicy(localDeviceID: localDeviceID).admits(envelope, now: now),
              let summary = request.reason, let invitation = RemoteInvitation(summary: summary, now: now),
              !entries.contains(where: { $0.id == request.id }) else { return }
        let entry = Entry(id: request.id, invitation: invitation)
        entries.removeAll { $0.invitation.link == invitation.link }
        entries.insert(entry, at: 0)
        entries = Array(entries.prefix(5))
        // Only supported, parsed Studio invitations are auto-launched. An
        // arbitrary registered URL scheme must not open from a notification.
        if entry.invitation.opensStudio {
            pending = (entry.id, min(request.expiresAt, now.addingTimeInterval(10)))
        }
    }

    public mutating func takeAutomaticOpen(isActive: Bool, now: Date = Date()) -> Entry? {
        prune(at: now)
        guard isActive, let pending else { return nil }
        self.pending = nil
        return entries.first { $0.id == pending.id }
    }

    public mutating func prune(at now: Date = Date()) {
        entries.removeAll { $0.invitation.expiresAt <= now }
        if let pending, pending.deadline <= now || !entries.contains(where: { $0.id == pending.id }) {
            self.pending = nil
        }
    }

    public mutating func remove(_ id: UUID) {
        entries.removeAll { $0.id == id }
        if pending?.id == id { pending = nil }
    }

    public mutating func cancelAutomaticOpen() { pending = nil }
}
