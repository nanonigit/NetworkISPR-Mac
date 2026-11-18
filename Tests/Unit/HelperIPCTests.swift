import XCTest
@testable import NetworkISPRCore

final class HelperIPCTests: XCTestCase {
    func testStartRequestRoundTripsWithOnlyTypedFields() throws {
        let request = HelperCaptureRequest(action: .start, interface: "lo0", authorized: true)
        let decoded = try HelperCaptureRequest.decode(JSONEncoder().encode(request))
        XCTAssertEqual(decoded.action, .start)
        XCTAssertEqual(decoded.interface, "lo0")
        XCTAssertEqual(decoded.authorized, true)
    }

    func testUnknownActionsExtraFieldsAndOversizedInputAreRejected() {
        let payloads = ["{\"action\":\"run\",\"command\":\"id\"}",
                        "{\"action\":\"next\",\"path\":\"/tmp/file\"}",
                        "{\"action\":\"next\",\"interface\":\"lo0\"}",
                        "{\"action\":\"start\",\"interface\":\"lo0\"}",
                        "{\"action\":\"stop\",\"authorized\":true}", "[]", "{}", String(repeating: " ", count: 4097)]
        for payload in payloads {
            XCTAssertThrowsError(try HelperCaptureRequest.decode(Data(payload.utf8)), payload)
        }
    }

    func testGateRejectsOverlappingOversizedAndClosedRequests() {
        let gate = HelperRequestGate()
        XCTAssertFalse(gate.begin(byteCount: 4097))
        XCTAssertTrue(gate.begin(byteCount: 20))
        XCTAssertFalse(gate.begin(byteCount: 20))
        gate.finish()
        XCTAssertTrue(gate.begin(byteCount: 20))
        XCTAssertTrue(gate.close())
        XCTAssertFalse(gate.close())
        gate.finish()
        XCTAssertFalse(gate.begin(byteCount: 20))
    }

    func testClosedConnectionCannotStartOrReadAndCloseIsIdempotent() async throws {
        let session = HelperConnectionSession(broker: HelperCaptureBroker())
        await session.close()
        await session.close()
        let request = try JSONEncoder().encode(HelperCaptureRequest(action: .start, interface: "lo0", authorized: true))
        do { _ = try await session.handle(request); XCTFail() } catch {}
    }

    func testIdleStopAcknowledgesProtocolVersionWithoutOpeningCapture() async throws {
        let session = HelperConnectionSession(broker: HelperCaptureBroker())
        let encoded = try JSONEncoder().encode(HelperCaptureRequest(action: .stop))
        let reply = try await session.handle(encoded)
        let decoded = try JSONDecoder().decode(HelperCaptureReply.self, from: reply)
        XCTAssertEqual(decoded.version, 1)
        XCTAssertNil(decoded.batch)
        await session.close()
    }
}
