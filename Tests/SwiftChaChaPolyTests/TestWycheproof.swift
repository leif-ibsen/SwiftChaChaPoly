//
//  Test2.swift
//  
//
//  Created by Leif Ibsen on 12/09/2023.
//

import Testing
@testable import SwiftChaChaPoly
import Foundation

// Test vectors from project Wycheproof - chacha20_poly1305_test.json

@Suite struct TestWycheproof {

    static func hex2bytes(_ x: String) -> Bytes {
        let b = [Byte](x.utf8)
        var bytes = Bytes(repeating: 0, count: b.count / 2)
        for i in 0 ..< bytes.count {
            let b0 = b[2 * i]
            let b1 = b[2 * i + 1]
            bytes[i] = ((b0 > 57 ? b0 - 97 + 10 : b0 - 48) << 4) | (b1 > 57 ? b1 - 97 + 10 : b1 - 48)
        }
        return bytes
    }

    init() throws {
        let url = Bundle.module.url(forResource: "Wycheproof", withExtension: "rsp")!
        makeTests(try Data(contentsOf: url))
    }

    struct chaChaPolyTest {
        let tcId: String
        let key: Bytes
        let iv: Bytes
        let aad: Bytes
        let msg: Bytes
        let ct: Bytes
        let tag: Bytes
        let result: String

        init(_ tcId: String, _ key: String, _ iv: String, _ aad: String, _ msg: String, _ ct: String, _ tag: String, _ result: String) {
            self.tcId = tcId
            self.key = hex2bytes(key)
            self.iv = hex2bytes(iv)
            self.aad = hex2bytes(aad)
            self.msg = hex2bytes(msg)
            self.ct = hex2bytes(ct)
            self.tag = hex2bytes(tag)
            self.result = result
        }
    }
    
    var tests: [chaChaPolyTest] = []
    
    mutating func makeTests(_ data: Data) {
        let s = String(decoding: data, as: UTF8.self)
        var lines = s.components(separatedBy: .newlines)
        var i = 0
        while i < lines.count {
            lines[i].removeFirst(7)
            lines[i + 1].removeFirst(6)
            lines[i + 2].removeFirst(5)
            lines[i + 3].removeFirst(6)
            lines[i + 4].removeFirst(6)
            lines[i + 5].removeFirst(5)
            lines[i + 6].removeFirst(6)
            lines[i + 7].removeFirst(9)
            let tcId = lines[i]
            let key = lines[i + 1]
            let iv = lines[i + 2]
            let aad = lines[i + 3]
            let msg = lines[i + 4]
            let ct = lines[i + 5]
            let tag = lines[i + 6]
            let result = lines[i + 7]
            tests.append(chaChaPolyTest(tcId, key, iv, aad, msg, ct, tag, result))
            i += 9
        }
    }

    @Test func test() throws {
        for t in tests {
            let chaChaPoly = try ChaChaPoly(t.key, t.iv)
            var ct = t.msg
            let tag = chaChaPoly.encrypt(&ct, t.aad)
            if t.result == "valid" {
                #expect(tag == t.tag)
                #expect(chaChaPoly.decrypt(&ct, t.tag, t.aad))
                #expect(ct == t.msg)
            } else {
                #expect(tag != t.tag)
                #expect(!chaChaPoly.decrypt(&ct, t.tag, t.aad))
            }
        }
    }

    @Test func testException() throws {
        do {
            let _ = try ChaChaPoly(Bytes(repeating: 1, count: 10), Bytes(repeating: 1, count: 12))
            #expect(Bool(false), "Expected Ex.keySize exception")
        } catch ChaChaPoly.Ex.keySize {
        } catch {
            #expect(Bool(false), "Expected Ex.keySize exception")
        }
        do {
            let _ = try ChaChaPoly(Bytes(repeating: 1, count: 32), Bytes(repeating: 1, count: 10))
            #expect(Bool(false), "Expected Ex.nonceSize exception")
        } catch ChaChaPoly.Ex.nonceSize {
        } catch {
            #expect(Bool(false), "Expected Ex.nonceSize exception")
        }
    }

}
