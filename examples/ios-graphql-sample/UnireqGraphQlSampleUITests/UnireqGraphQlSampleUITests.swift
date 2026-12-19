import XCTest

final class UnireqGraphQlSampleUITests: XCTestCase {

    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testRendersFetchedGraphQlDashboardOverTls13() {
        let app = XCUIApplication()
        if let endpoint = ProcessInfo.processInfo.environment["UNIREQ_GRAPHQL_ENDPOINT"] {
            app.launchEnvironment["UNIREQ_GRAPHQL_ENDPOINT"] = endpoint
        }
        app.launch()

        let status = app.staticTexts["status_text"]
        XCTAssertTrue(status.waitForExistence(timeout: 10), "status_text should exist")

        let loadedPredicate = NSPredicate(format: "label CONTAINS %@", "HTTP 200")
        expectation(for: loadedPredicate, evaluatedWith: status)
        waitForExpectations(timeout: 15)

        XCTAssertTrue(
            status.label.contains("TLSv1.3"),
            "Expected TLSv1.3 in status label, got: \(status.label)"
        )

        let summary = app.staticTexts["summary_text"]
        XCTAssertTrue(summary.waitForExistence(timeout: 5), "summary_text should appear")
        XCTAssertTrue(summary.label.contains("ishii-kanade"), "summary: \(summary.label)")
        XCTAssertTrue(summary.label.contains("TLSv1.3"), "summary: \(summary.label)")
        XCTAssertTrue(summary.label.contains("rustls + ring"), "summary: \(summary.label)")

        let projects = app.staticTexts["projects_text"]
        XCTAssertTrue(projects.waitForExistence(timeout: 5), "projects_text should appear")
        XCTAssertTrue(projects.label.contains("unireq"), "projects: \(projects.label)")
        XCTAssertTrue(projects.label.contains("graphql-mobile-gateway"), "projects: \(projects.label)")
    }
}
