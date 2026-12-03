import Foundation
import Security

/// The developer's name for a rule's signing team, in plain words (#406).
///
/// A rule only records the team id that signed its app (#364), which means
/// nothing to most people. The name ("Google LLC") is in the certificate Apple
/// issued to that team, so it is read from an app on disk at the moment it is
/// shown, never stored or trusted from anywhere else.
///
/// The name is only taken from a valid signature whose leaf certificate was
/// issued under Apple's root to exactly that team (its subject OU is the team
/// id). A Mac App Store app is re-signed with Apple's own certificate, whose
/// subject names Apple rather than the developer, so it fails that check and
/// gives no name; its rule keeps showing the team id. Apple's own code is
/// labelled "Apple" without a lookup.
public enum DeveloperName {
    /// Longest name shown; real ones are a few dozen characters.
    static let maxNameLength = 128

    /// The developer name Apple's certificate gives `team`, read from the code
    /// at `path` (an .app bundle or an executable), or nil when that code is
    /// not validly signed by `team` or the certificate names no organization.
    /// Reads and checks the signature on disk: never call it on the main thread
    /// or a verdict path.
    public static func name(team: String, codeAt path: String) -> String? {
        guard isTeamId(team), !path.isEmpty else { return nil }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
              let code else { return nil }
        // `team` is ten upper-case letters and digits, so it cannot break out
        // of the quoted requirement.
        var requirement: SecRequirement?
        let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return nil }
        // Resources are not hashed (that would read the whole bundle each time);
        // the executable, its code directory and its certificates are checked.
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        guard SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any],
              let certificates = dict[kSecCodeInfoCertificates as String] as? [SecCertificate],
              let leaf = certificates.first else { return nil }
        let subject = subjectFields(leaf)
        // The requirement already checked the OU; say so again here so the
        // name can never come from a certificate for another team.
        guard subject[kSecOIDOrganizationalUnitName as String]?.contains(team) == true,
              let organization = subject[kSecOIDOrganizationName as String]?.first else { return nil }
        return cleaned(organization)
    }

    /// A real team id: ten upper-case letters and digits. Apple's own code
    /// (`CodeSigningIdentity.appleTeam`) has none and is not looked up.
    static func isTeamId(_ team: String) -> Bool {
        team != CodeSigningIdentity.appleTeam && RuleTransportBoundary.isWellFormedTeamId(team)
    }

    /// One line of printable text, cut to `maxNameLength`, or nil when empty.
    static func cleaned(_ raw: String) -> String? {
        let oneLine = raw.unicodeScalars
            .map { CharacterSet.controlCharacters.contains($0) ? " " : String($0) }
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !oneLine.isEmpty else { return nil }
        return oneLine.count > maxNameLength ? String(oneLine.prefix(maxNameLength)) + "…" : oneLine
    }

    /// The certificate's subject, OID to values.
    private static func subjectFields(_ certificate: SecCertificate) -> [String: [String]] {
        let keys = [kSecOIDX509V1SubjectName] as CFArray
        guard let values = SecCertificateCopyValues(certificate, keys, nil) as? [String: Any],
              let subject = values[kSecOIDX509V1SubjectName as String] as? [String: Any],
              let entries = subject[kSecPropertyKeyValue as String] as? [[String: Any]] else { return [:] }
        var fields: [String: [String]] = [:]
        for entry in entries {
            guard let oid = entry[kSecPropertyKeyLabel as String] as? String,
                  let value = entry[kSecPropertyKeyValue as String] as? String else { continue }
            fields[oid, default: []].append(value)
        }
        return fields
    }
}
