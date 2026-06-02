import Foundation
import Security

// 1. Low:        Keychain AfterFirstUnlock （no face id check)
// 2. Middle:    Keychain WhenUnlockedThisDeviceOnly + biometryAny （every time get will check faceID)
// 3. High:    Keychain WhenUnlockedThisDeviceOnly  + biometryAny + secure enclave （data is encrypted)
public enum KeychainSecurityLevel {
    case low
    case middle
    case high

    var attrDescription: String {
        switch self {
        case .low:
            return "low"
        case .middle:
            return "middle"
        case .high:
            return "high"
        }
    }

    var accessibleAttribute: CFString {
        switch self {
        case .low:
            return kSecAttrAccessibleAfterFirstUnlock
        case .middle, .high:
            return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
    }

    var accessControlFlags: SecAccessControlCreateFlags {
        switch self {
        case .low:
            return []
        case .middle, .high:
            return .biometryAny
        }
    }
}
