import AppKit
import SwiftUI

/// Place in a fixed sidebar inset or in the toolbar of a sidebar-less window.
@MainActor
struct ProductIdentityHeader: View {
    enum Product: String {
        case ispr = "NetworkISPR", pntr = "NetworkPNTR"
        case audit = "RepoAUDT", fret = "FretBox"

        func subtitle(_ ja: Bool) -> String {
            switch self {
            case .ispr: return ja ? "ネットワーク通信解析" : "Traffic Analyzer"
            case .pntr: return ja ? "セキュリティ診断" : "Security Assessment"
            case .audit: return ja ? "リポジトリ監査" : "Repository Audit"
            case .fret: return ja ? "ギター・ベース練習" : "Guitar & Bass"
            }
        }
    }

    let product: Product
    let japanese: Bool
    var badge: String? = Self.buildBadge

    static var buildBadge: String? {
        let bundle = Bundle.main
        let id = bundle.bundleIdentifier ?? ""
        let metadata = [bundle.object(forInfoDictionaryKey: "BuildChannel") as? String,
                        bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
                        id, bundle.bundleURL.deletingPathExtension().lastPathComponent]
            .compactMap { $0 }.joined(separator: " ").lowercased()
            .split { !$0.isLetter && !$0.isNumber }
        if metadata.contains(where: { $0.hasPrefix("rc") && $0.dropFirst(2).allSatisfy(\.isNumber) }) { return "RC" }
        if !Set(metadata.map(String.init)).isDisjoint(with: ["verification","verify","test","uat","qa","preview","staging","検証版"]) { return "TEST" }
        // Personal builds use the local policy backend. Identify the installed app by location.
        if id == "com.nanonigit.NetworkISPRMac",
           bundle.bundleURL.standardizedFileURL.path == "/Applications/NetworkISPR Mac.app" {
            return nil
        }
        #if DEBUG
        return "DEV"
        #else
        if metadata.contains("dev") || metadata.contains("development") || metadata.contains("debug") { return "DEV" }
        switch id {
        case "com.nanonigit.NetworkISPRMac", "com.nanonigit.artex-mac",
             "com.naoki.RepoAUDT-Mac", "com.nanonigit.FretBox": return nil
        default: return "?"
        }
        #endif
    }
    var compact = false
    var about: () -> Void = { NSApp.orderFrontStandardAboutPanel(nil) }

    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }

    var body: some View {
        HStack(spacing: compact ? 5 : 8) {
            Image(nsImage: NSApp.applicationIconImage ?? NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath))
                .resizable().interpolation(.high).scaledToFit()
                .frame(width: compact ? 20 : 30, height: compact ? 20 : 30)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 4) {
                    Text(verbatim: product.rawValue)
                        .font(.system(size: compact ? 12 : 14, weight: .semibold))
                        .lineLimit(1).minimumScaleFactor(0.8)
                    if let badge, !badge.isEmpty {
                        Text(verbatim: badge).font(.system(size: 10, weight: .bold))
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(Color.orange.opacity(0.22), in: Capsule())
                            .fixedSize()
                    }
                }
                if !compact {
                    Text(verbatim: product.subtitle(japanese))
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                        .lineLimit(1).minimumScaleFactor(0.85)
                }
            }
        }
        .padding(.horizontal, compact ? 0 : 12)
        .frame(minHeight: compact ? 22 : 48)
        .contentShape(Rectangle())
        .onTapGesture(perform: about)
        .focusable(false)
        .focusEffectDisabled()
        .help(Text(verbatim: product.rawValue + " " + version))
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(Text(verbatim: [japanese ? "このアプリについて" : "About", product.rawValue, badge ?? "", version].joined(separator: " ")))
    }
}
