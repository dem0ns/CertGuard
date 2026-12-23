import Foundation

/// Deterministic two-language localization helper.
/// App extensions do not always inherit the host app's preferred localization when resolving
/// `NSLocalizedString` (notably for notifications), so we explicitly pick the matching `.lproj`
/// bundle from the user's preferred languages (Simplified Chinese vs. English fallback).
enum CertGuardLocalization {
    enum Language: String {
        case english = "en"
        case simplifiedChinese = "zh-Hans"
    }

    static var currentLanguage: Language {
        for identifier in Locale.preferredLanguages {
            let lower = identifier.lowercased()
            if lower.hasPrefix("zh-hans") || lower.hasPrefix("zh-cn") || lower.hasPrefix("zh-sg") || lower == "zh" {
                return .simplifiedChinese
            }
            if lower.hasPrefix("zh") {
                // Traditional Chinese falls back to the closest available localization.
                return .simplifiedChinese
            }
            if lower.hasPrefix("en") {
                return .english
            }
        }
        return .english
    }

    private static func bundle(for language: Language) -> Bundle {
        if let path = Bundle.main.path(forResource: language.rawValue, ofType: "lproj"),
           let bundle = Bundle(path: path) {
            return bundle
        }
        return Bundle.main
    }

    static func string(_ key: String, comment: String = "") -> String {
        let chosen = bundle(for: currentLanguage)
        let value = chosen.localizedString(forKey: key, value: nil, table: nil)
        if value == key {
            // Fall back to the system lookup / development language if the chosen table lacks the key.
            return NSLocalizedString(key, comment: comment)
        }
        return value
    }

    static func format(_ key: String, _ args: CVarArg...) -> String {
        String(format: string(key), arguments: args)
    }
}
