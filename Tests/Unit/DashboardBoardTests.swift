import XCTest
@testable import NetworkISPRCore

final class DashboardBoardTests: XCTestCase {
    func testLinkSamplingRequiresVisibleConsumer() {
        var board = DashboardBoard(blocks: [DashboardBlock("chart.speed", hidden: false),
                                            DashboardBlock("metric.http", hidden: false)])
        XCTAssertTrue(board.needsLinkReadings)
        board.blocks[0].collapsed = true
        XCTAssertFalse(board.needsLinkReadings)
        for id in ["metric.pps", "metric.rate"] {
            board.blocks.append(DashboardBlock(id, hidden: false))
            XCTAssertTrue(board.needsLinkReadings)
            board.blocks[board.blocks.count - 1].hidden = true
            XCTAssertFalse(board.needsLinkReadings)
        }
    }

    func testMigrationCrossSectionMovementAndModeIsolation() throws {
        let suite = "board-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName:suite))
        defer { defaults.removePersistentDomain(forName:suite) }
        let prefs = UIPreferences(defaults:defaults)
        prefs.setDashboardSectionOrder([.charts,.topology])
        prefs.setDashboardChartOrder([.errors,.speed])
        prefs.setHiddenDashboardSections([.devicesAndEvents])
        var board = prefs.board(.advanced)
        let simple = prefs.board(.simple)
        XCTAssertEqual(board.blocks.first?.id,"chart.errors")
        XCTAssertTrue(board.blocks.contains { $0.id == "devices" && $0.hidden })
        let ids = Set(board.blocks.map(\.id))
        XCTAssertEqual(ids.count,board.blocks.count)
        XCTAssertEqual(ids.filter { $0.hasPrefix("chart.") }.count,13)
        for chart in DashboardChartID.allCases {
            let id = "chart." + chart.rawValue
            board.move(id,beside:"metric.http",after:true)
            let i = try XCTUnwrap(board.blocks.firstIndex { $0.id == "metric.http" })
            XCTAssertEqual(board.blocks[i+1].id,id)
        }
        board.blocks[0].width = 9
        board.blocks[0].height = 300
        board.blocks[0].collapsed = true
        board.locked = true
        prefs.saveBoard(board,mode:.advanced)
        board.move("metric.http",beside:"devices",after:true)
        XCTAssertEqual(UIPreferences(defaults:defaults).board(.advanced),board)
        XCTAssertEqual(prefs.board(.simple),simple)
        let missing = board.blocks.removeLast().id
        prefs.saveBoard(board,mode:.advanced)
        XCTAssertEqual(prefs.board(.advanced).blocks.last?.id,missing)
        board.blocks[0].width = -1
        prefs.saveBoard(board,mode:.advanced)
        XCTAssertEqual(prefs.board(.advanced),prefs.defaultBoard(.advanced,migrate:true))
        defaults.set(Data([255]),forKey:"NetworkISPR.board.v1.Advanced")
        XCTAssertEqual(prefs.board(.advanced),prefs.defaultBoard(.advanced,migrate:true))
    }

    func testNamedBoardIsSeparateFromLiveLayout() throws {
        let suite = "board-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName:suite))
        defer { defaults.removePersistentDomain(forName:suite) }
        let prefs = UIPreferences(defaults:defaults)
        var custom = prefs.board(.advanced)
        custom.blocks[0].collapsed = true
        prefs.storeNamedBoard(custom,name:"QA",mode:.advanced)
        XCTAssertEqual(prefs.boardNames(.advanced),["QA"])
        XCTAssertEqual(prefs.namedBoard("QA",mode:.advanced),custom)
        XCTAssertNil(prefs.namedBoard("QA",mode:.simple))
        XCTAssertNotEqual(prefs.board(.advanced),custom)
        prefs.storeNamedBoard(nil,name:"QA",mode:.advanced)
        XCTAssertTrue(prefs.boardNames(.advanced).isEmpty)
    }

    func testLinkIntervalsResetAndReconnect() throws {
        for seconds in [1,2,5,10] {
            var link = LinkHistory()
            func reading(_ time:Int,_ bytes:UInt64) -> LinkReading {
                LinkReading(name:"qa",instant:Double(time*seconds),rx:bytes,tx:0,incoming:bytes,outgoing:0)
            }
            for index in 0...125 { link.sample(reading(index,UInt64(index * seconds))) }
            XCTAssertEqual(link.points.count,120)
            XCTAssertEqual(link.points.last?.down,8)
            link.sample(reading(126,0))
            XCTAssertNil(link.average)
            link.sample(nil)
            XCTAssertNil(link.previous)
            link.sample(reading(128,999))
            XCTAssertTrue(link.points.isEmpty)
            link.sample(reading(129,999))
            XCTAssertEqual(link.points.last?.total,0)
        }
    }
}
