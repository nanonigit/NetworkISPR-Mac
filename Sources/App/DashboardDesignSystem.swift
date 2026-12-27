import SwiftUI
import AppKit

/// Native macOS SwiftUI semantic status tokens inspired by NetworkPNTR's Wave M DesignSystem.
/// Always combines color + SF Symbol + text so status is never conveyed by color alone.
enum ISPRSemanticStatus: Equatable {
    case active       // Green: running / verified / connected
    case primary      // Accent: in-progress / selected
    case warning      // Orange: candidate / attention / user-confirmed only
    case error        // Red: failed / fault active / emergency stop
    case standby      // Gray: stopped / idle
    case unverified   // Gray: not yet verified (distinct icon from standby & active)

    var color: Color {
        switch self {
        case .active: return .green
        case .primary: return .blue
        case .warning: return .yellow
        case .error: return .red
        case .standby: return .secondary
        case .unverified: return .secondary
        }
    }

    var defaultIcon: String {
        switch self {
        case .active: return "checkmark.circle.fill"
        case .primary: return "arrow.triangle.2.circlepath"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        case .standby: return "pause.circle"
        case .unverified: return "questionmark.circle"
        }
    }
}

struct ISPRStatusBadge: View {
    let label: String
    let status: ISPRSemanticStatus
    var icon: String? = nil

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: icon ?? status.defaultIcon)
                .isprFont(.caption2)
            Text(label)
                .isprFont(.caption2, weight: .semibold)
                .lineLimit(2)
        }
        .foregroundStyle(status.color)
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(status.color.opacity(0.12), in: Capsule())
        .overlay(Capsule().strokeBorder(status.color.opacity(0.28), lineWidth: 0.75))
    }
}

struct ISPRFilterBar<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        HStack(spacing: 10) {
            content()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.75), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(.separator.opacity(0.5), lineWidth: 1))
    }
}

// Report only the first header in a composite block. The controls remain
// outside the card button and the chart's tap gesture.
struct BoardHeaderBounds: PreferenceKey {
    static var defaultValue: Anchor<CGRect>? { nil }
    static func reduce(value: inout Anchor<CGRect>?, nextValue: () -> Anchor<CGRect>?) {
        value = value ?? nextValue()
    }
}

private struct BoardControlsKey: EnvironmentKey {
    static let defaultValue = false
}

extension EnvironmentValues {
    var boardControls: Bool {
        get { self[BoardControlsKey.self] }
        set { self[BoardControlsKey.self] = newValue }
    }
}

struct BoardHeader<Content: View>: View {
    @Environment(\.boardControls) private var controls
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(.leading, controls ? 32 : 0)
            .padding(.trailing, controls ? 28 : 0)
            .frame(maxWidth: .infinity, minHeight: 28, alignment: .leading)
            .anchorPreference(key: BoardHeaderBounds.self, value: .bounds) { $0 }
    }
}

struct ISPRCard<Content: View>: View {
    let title: String
    var subtitle: String? = nil
    var badgeText: String? = nil
    var badgeStatus: ISPRSemanticStatus = .standby
    var actionTitle: String? = nil
    var action: (() -> Void)? = nil
    @ViewBuilder let content: () -> Content

    private var heading: some View {
        Text(title).isprFont(.headline)
            .fixedSize(horizontal: false, vertical: true)
            .help(subtitle ?? title)
            .accessibilityHint(subtitle ?? "")
    }

    @ViewBuilder private var status: some View {
        if let badgeText { ISPRStatusBadge(label: badgeText, status: badgeStatus) }
    }

    @ViewBuilder private var detail: some View {
        if let actionTitle, let action {
            Button(actionTitle, action: action).buttonStyle(.link).isprFont(.caption)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            BoardHeader {
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 6) {
                        heading.fixedSize()
                        Spacer(minLength: 0)
                        status.fixedSize()
                        detail.fixedSize()
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        heading
                        HStack(spacing: 6) { status; detail }
                    }
                }
            }
            content().environment(\.boardControls, false)
        }
        .padding(.horizontal, 16)
        .padding(.top, 6)
        .padding(.bottom, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(.separator.opacity(0.45), lineWidth: 1))
    }
}

struct ISPRSummaryKPICard: View {
    let title: String
    let value: String
    let detail: String
    let icon: String
    let color: Color
    var action: (() -> Void)? = nil
    @State private var isHovering = false

    var body: some View {
        Group {
            if let action {
                Button(action: action) { cardBody }
                    .buttonStyle(.plain)
                    .onHover { hovering in
                        isHovering = hovering
                        if hovering { NSCursor.pointingHand.push() } else { NSCursor.pop() }
                    }
            } else {
                cardBody
            }
        }
    }

    private var cardBody: some View {
        VStack(alignment: .leading, spacing: 8) {
            BoardHeader {
                Label(title, systemImage: icon)
                    .isprFont(.caption, weight: .semibold)
                    .foregroundStyle(color)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(value)
                .isprFont(.title2, weight: .bold)
                .monospacedDigit()
                .foregroundStyle(.primary)
                .lineLimit(2)
            Text(detail)
                .isprFont(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 14).padding(.top, 6).padding(.bottom, 12)
        .frame(maxWidth: .infinity, minHeight: 102, alignment: .topLeading)
        .background(
            Color(nsColor: .controlBackgroundColor)
                .opacity(isHovering ? 1.0 : 0.92),
            in: RoundedRectangle(cornerRadius: 10)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(isHovering ? color.opacity(0.55) : Color.secondary.opacity(0.22), lineWidth: isHovering ? 1.25 : 1)
        )
    }
}

struct ISPREmergencyBanner: View {
    let title: String
    let detail: String
    let buttonTitle: String
    let action: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: "exclamationmark.octagon.fill")
                .isprFont(.title3)
                .foregroundStyle(.red)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).isprFont(.headline).foregroundStyle(.red)
                Text(detail).isprFont(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(role: .destructive, action: action) {
                Label(buttonTitle, systemImage: "stop.circle.fill")
            }
            .isprProminentButton(destructive: true)
        }
        .padding(12)
        .background(Color.red.opacity(0.10), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.red.opacity(0.35), lineWidth: 1))
    }
}

extension View {
    /// UAT-09: Explicit high-contrast prominent button tint so primary and destructive buttons
    /// stay readable in Dark Mode even when macOS System Accent Color is set to Graphite.
    func isprProminentButton(destructive: Bool = false) -> some View {
        self
            .buttonStyle(.borderedProminent)
            .tint(destructive ? .red : .blue)
            .foregroundStyle(.white)
    }

    /// Applies a macOS-safe scaled font driven by `\.isprFontScale` so 80%–140% font scaling
    /// visibly resizes all headings, body text, badges, captions, and monospaced text immediately.
    func isprFont(
        _ style: ISPRTextStyle,
        weight: Font.Weight? = nil,
        design: Font.Design = .default,
        monospacedDigit: Bool = false
    ) -> some View {
        modifier(ISPRScaledFontModifier(
            style: style,
            weight: weight,
            design: design,
            monospacedDigits: monospacedDigit
        ))
    }
}

private struct ISPRFontScaleKey: EnvironmentKey {
    static let defaultValue: Double = 1.0
}

extension EnvironmentValues {
    var isprFontScale: Double {
        get { self[ISPRFontScaleKey.self] }
        set { self[ISPRFontScaleKey.self] = newValue }
    }
}

enum ISPRTextStyle {
    case largeTitle
    case title
    case title2
    case title3
    case headline
    case subheadline
    case body
    case callout
    case caption
    case caption2
    case heroIcon

    var baseSize: CGFloat {
        switch self {
        case .largeTitle: return 26
        case .title: return 22
        case .title2: return 17
        case .title3: return 15
        case .headline: return 13
        case .subheadline: return 12
        case .body: return 13
        case .callout: return 12
        case .caption: return 11
        case .caption2: return 10
        case .heroIcon: return 34
        }
    }

    var defaultWeight: Font.Weight {
        switch self {
        case .headline: return .semibold
        default: return .regular
        }
    }
}

private struct ISPRScaledFontModifier: ViewModifier {
    @Environment(\.isprFontScale) private var scale
    let style: ISPRTextStyle
    let weight: Font.Weight?
    let design: Font.Design
    let monospacedDigits: Bool

    func body(content: Content) -> some View {
        let baseFont = Font.system(
            size: style.baseSize * CGFloat(scale),
            weight: weight ?? style.defaultWeight,
            design: design
        )
        if monospacedDigits {
            content.font(baseFont.monospacedDigit())
        } else {
            content.font(baseFont)
        }
    }
}
