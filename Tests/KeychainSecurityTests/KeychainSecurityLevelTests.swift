import XCTest
import Security
@testable import KeychainSecurity

final class KeychainSecurityLevelTests: XCTestCase {

    var keychain: KeychainAccess = KeychainSecurity.shared
    var helper:KeychainTestHelper = .init()
    
    var lowUser:String = "lowUser"
    var middleUser:String = "middleUser"
    var highUser:String = "highUser"
    
    let testService: String = "TestService"

    func testAccessibleAttribute_whenLevelLow_shouldUseAfterFirstUnlock() {
        XCTAssertEqual(KeychainSecurityLevel.low.accessibleAttribute as String,
                       kSecAttrAccessibleAfterFirstUnlock as String)
    }

    func testAccessibleAttribute_whenLevelMiddle_shouldUseWhenUnlockedThisDeviceOnly() {
        XCTAssertEqual(KeychainSecurityLevel.middle.accessibleAttribute as String,
                       kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }

    func testAccessibleAttribute_whenLevelHigh_shouldUseWhenUnlockedThisDeviceOnly() {
        XCTAssertEqual(KeychainSecurityLevel.high.accessibleAttribute as String,
                       kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
    }
    
    func testLevelLow() {
        cleanEnv()
        let expectItem = KeychainItem(withMock: lowUser, service: testService)
        
        try! keychain.store(item: expectItem,
                            withSecurityLevel: .low)
        
        let testItem = try! keychain.getItem(withKey: expectItem.key,
                                             forService: expectItem.service)
        
        XCTAssertEqual(testItem, expectItem)
    }
    
    func testLevelMiddle() {
        cleanEnv()
        
        let expectItem = KeychainItem(withMock: middleUser, service: testService)
        
        try! keychain.store(item: expectItem,
                            withSecurityLevel: .middle)
        
        let testItem = try! keychain.getItem(withKey: expectItem.key,
                                             forService: expectItem.service)
        
        XCTAssertEqual(testItem, expectItem)
    }
    
    func testLevelHigh() {
        cleanEnv()
        
        let expectItem = KeychainItem(withMock: highUser, service: testService)
        
        try! keychain.store(item: expectItem,
                            withSecurityLevel: .high)
        
        let testItem = try! keychain.getItem(withKey: expectItem.key,
                                             forService: expectItem.service)
        
        XCTAssertEqual(testItem, expectItem)
    }
    
    func testLevelHighStore() {
        cleanEnv()
        
        let expectItem = KeychainItem(withMock: highUser, service: testService)
        
        try! keychain.store(item: expectItem,
                            withSecurityLevel: .high)
        
    }
    
    private func cleanEnv() {
        helper.clearKeychain(service: lowUser)
        helper.clearKeychain(service: middleUser)
        helper.clearKeychain(service: highUser)
    }
}
