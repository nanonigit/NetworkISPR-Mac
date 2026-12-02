import Foundation
import CryptoKit

public enum DecoderTransform: String, CaseIterable, Identifiable, Sendable {
    case urlEncode = "URL Encode"
    case urlDecode = "URL Decode"
    case base64Encode = "Base64 Encode"
    case base64Decode = "Base64 Decode"
    case hexEncode = "Hex Encode"
    case hexDecode = "Hex Decode"
    case htmlEncode = "HTML Encode"
    case htmlDecode = "HTML Decode"
    case sha256 = "SHA-256"
    case jwtInspect = "JWT Inspect"
    public var id: String { rawValue }
}

public enum DecoderError: Error, LocalizedError, Sendable {
    case invalidInput(String)

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let msg): return msg
        }
    }
}

public enum TransformCodec {
    public static func apply(_ transform: DecoderTransform, to input: String) throws -> String {
        switch transform {
        case .urlEncode:
            var allowed = CharacterSet.alphanumerics
            allowed.insert(charactersIn: "-._~")
            return input.addingPercentEncoding(withAllowedCharacters: allowed) ?? input

        case .urlDecode:
            let plusReplaced = input.replacingOccurrences(of: "+", with: " ")
            guard let decoded = plusReplaced.removingPercentEncoding else {
                throw DecoderError.invalidInput("Invalid percent-encoded input.")
            }
            return decoded

        case .base64Encode:
            return Data(input.utf8).base64EncodedString()

        case .base64Decode:
            let normalized = normalizeBase64(input)
            guard let data = Data(base64Encoded: normalized),
                  let text = String(data: data, encoding: .utf8) else {
                throw DecoderError.invalidInput("Invalid Base64 or non-UTF8 payload.")
            }
            return text

        case .hexEncode:
            return Data(input.utf8).map { String(format: "%02x", $0) }.joined()

        case .hexDecode:
            let cleaned = input.replacingOccurrences(of: " ", with: "")
                .replacingOccurrences(of: "\n", with: "")
                .replacingOccurrences(of: "0x", with: "")
            guard cleaned.count % 2 == 0 else {
                throw DecoderError.invalidInput("Hex string must have an even number of characters.")
            }
            var bytes = Data()
            bytes.reserveCapacity(cleaned.count / 2)
            var idx = cleaned.startIndex
            while idx < cleaned.endIndex {
                let next = cleaned.index(idx, offsetBy: 2)
                guard let byte = UInt8(cleaned[idx..<next], radix: 16) else {
                    throw DecoderError.invalidInput("Invalid hex byte at '\(cleaned[idx..<next])'.")
                }
                bytes.append(byte)
                idx = next
            }
            guard let text = String(data: bytes, encoding: .utf8) else {
                throw DecoderError.invalidInput("Decoded hex bytes are not valid UTF-8.")
            }
            return text

        case .htmlEncode:
            return input
                .replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
                .replacingOccurrences(of: "\"", with: "&quot;")
                .replacingOccurrences(of: "'", with: "&#39;")

        case .htmlDecode:
            return input
                .replacingOccurrences(of: "&#39;", with: "'")
                .replacingOccurrences(of: "&quot;", with: "\"")
                .replacingOccurrences(of: "&gt;", with: ">")
                .replacingOccurrences(of: "&lt;", with: "<")
                .replacingOccurrences(of: "&amp;", with: "&")

        case .sha256:
            let digest = SHA256.hash(data: Data(input.utf8))
            return digest.map { String(format: "%02x", $0) }.joined()

        case .jwtInspect:
            let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
            let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
            guard parts.count == 3 else {
                throw DecoderError.invalidInput("JWT must have 3 dot-separated segments (header.payload.signature).")
            }
            let header = try prettyJSONFromBase64URL(String(parts[0]))
            let payload = try prettyJSONFromBase64URL(String(parts[1]))
            return """
            --- HEADER ---
            \(header)

            --- PAYLOAD ---
            \(payload)

            --- SIGNATURE (unverified) ---
            \(parts[2])
            """
        }
    }

    private static func normalizeBase64(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = s.count % 4
        if remainder > 0 {
            s += String(repeating: "=", count: 4 - remainder)
        }
        return s
    }

    private static func prettyJSONFromBase64URL(_ segment: String) throws -> String {
        guard let data = Data(base64Encoded: normalizeBase64(segment)) else {
            throw DecoderError.invalidInput("Invalid Base64URL segment in JWT.")
        }
        if let obj = try? JSONSerialization.jsonObject(with: data),
           let pretty = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
           let text = String(data: pretty, encoding: .utf8) {
            return text
        }
        return String(decoding: data, as: UTF8.self)
    }
}

public enum DiffLineKind: String, Sendable, Equatable {
    case equal
    case added
    case removed
}

public struct DiffLine: Identifiable, Sendable, Equatable {
    public let id: Int
    public let kind: DiffLineKind
    public let text: String
}

public struct TextDiffResult: Sendable, Equatable {
    public let lines: [DiffLine]
    public let addedCount: Int
    public let removedCount: Int
    public let equalCount: Int
    public let byteDelta: Int
}

public enum TextComparer {
    public static func diff(left: String, right: String) -> TextDiffResult {
        let leftLines = left.components(separatedBy: .newlines)
        let rightLines = right.components(separatedBy: .newlines)
        let changes = rightLines.difference(from: leftLines)

        var removedOffsets = Set<Int>()
        var insertedMap: [Int: String] = [:]
        for change in changes {
            switch change {
            case .remove(let offset, _, _):
                removedOffsets.insert(offset)
            case .insert(let offset, let element, _):
                insertedMap[offset] = element
            }
        }

        var output: [DiffLine] = []
        var nextID = 0
        var leftIdx = 0
        var rightIdx = 0
        var added = 0
        var removed = 0
        var equal = 0

        while leftIdx < leftLines.count || rightIdx < rightLines.count {
            if leftIdx < leftLines.count && removedOffsets.contains(leftIdx) {
                output.append(DiffLine(id: nextID, kind: .removed, text: leftLines[leftIdx]))
                nextID += 1
                removed += 1
                leftIdx += 1
            } else if rightIdx < rightLines.count, let inserted = insertedMap[rightIdx] {
                output.append(DiffLine(id: nextID, kind: .added, text: inserted))
                nextID += 1
                added += 1
                rightIdx += 1
            } else if leftIdx < leftLines.count && rightIdx < rightLines.count {
                output.append(DiffLine(id: nextID, kind: .equal, text: leftLines[leftIdx]))
                nextID += 1
                equal += 1
                leftIdx += 1
                rightIdx += 1
            } else if leftIdx < leftLines.count {
                output.append(DiffLine(id: nextID, kind: .removed, text: leftLines[leftIdx]))
                nextID += 1
                removed += 1
                leftIdx += 1
            } else {
                output.append(DiffLine(id: nextID, kind: .added, text: rightLines[rightIdx]))
                nextID += 1
                added += 1
                rightIdx += 1
            }
        }

        return TextDiffResult(
            lines: output,
            addedCount: added,
            removedCount: removed,
            equalCount: equal,
            byteDelta: right.utf8.count - left.utf8.count
        )
    }
}
