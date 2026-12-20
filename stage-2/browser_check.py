"""Optional browser integration test. Requires Playwright with Chromium."""
import threading
from playwright.sync_api import sync_playwright, expect

from service import Handler, Server, Service, encode
from test_service import SEED


def verify(service):
    def post(path, body, token="f"):
        status, data = service.request("POST", path, token, str(len(service.events)), encode(body).encode())
        assert status < 300, data

    post("/_test/reset", SEED)
    packages = []
    for eco in ("plain", "heron"):
        item = dict(ecosystem=eco, package="lib", version="1.0.0")
        packages.append(item)
        post("/releases", dict(item, day=0))
    post("/deployments/d/scans", dict(day=0, packages=packages), "s")
    for i in range(54):
        post("/advisories", dict(day=0, ecosystem="plain" if i < 52 else "heron",
             advisory_id=f"a{i:02}", package="lib", severity=90, likelihood=0,
             ranges=[dict(introduced=None, fixed=None)]))

    with Server(("127.0.0.1", 0), Handler) as server, sync_playwright() as playwright:
        server.service = service
        threading.Thread(target=server.serve_forever, daemon=True).start()
        browser = playwright.chromium.launch()
        page = browser.new_page()
        origin = f"http://127.0.0.1:{server.server_port}"
        urls = []
        page.on("request", lambda request: urls.append(request.url))
        page.goto(origin + "/dashboard")
        test = page.get_by_test_id
        expect(test("summary-risk")).to_be_hidden()
        visible = page.locator('[data-testid^="summary-"]:visible, [data-testid^="exposure-"]:visible')

        def check_locked():
            before = len(urls)
            test("dashboard-refresh").evaluate("button => button.click()")
            page.wait_for_load_state("networkidle")
            expect(visible).to_have_count(0, timeout=500)
            expect(test("dashboard-refresh")).to_be_disabled()
            assert len(urls) == before

        test("dashboard-token").fill("o")
        check_locked()
        test("dashboard-token").fill("red")
        test("dashboard-open").click()
        expect(test("dashboard-error")).to_be_visible()
        expect(test("exposures")).to_be_hidden()
        test("dashboard-token").fill("o")
        test("dashboard-open").click()
        expect(test("summary-open-exposures")).to_have_text("54")
        expect(test("exposures").locator("tr")).to_have_count(50)
        expect(test("exposures").locator("tr").last).to_have_attribute("data-testid", "exposure-d/a49")
        test("exposures-ecosystem").select_option("heron")
        expect(test("exposures").locator("tr")).to_have_count(2)
        expect(test("exposure-d/a52-package")).to_have_text("heron lib")
        expect(test("exposure-d/a52-due")).to_have_text("7")
        expect(test("exposure-d/a52-version")).to_have_text("1.0.0")
        expect(test("exposure-d/a52-state")).to_have_text("open")
        post("/advisories/a52/exploited", dict(day=8))
        test("dashboard-refresh").click()
        expect(test("summary-day")).to_have_text("8")
        expect(test("summary-overdue")).to_have_text("54")
        expect(test("summary-exploited-open")).to_have_text("1")
        expect(test("exposure-d/a52-state")).to_have_text("exploited")
        expect(test("exposure-d/a53-state")).to_have_text("overdue")
        expect(test("exposures-ecosystem")).to_have_value("heron")
        expect(test("dashboard-token")).to_have_value("o")
        test("dashboard-token").fill("wrong")
        check_locked()
        test("dashboard-token").fill("o")
        check_locked()
        test("dashboard-token").fill("wrong")
        test("dashboard-open").click()
        expect(test("dashboard-error")).to_be_visible()
        expect(test("summary-day")).to_be_hidden()
        expect(test("exposure-d/a52")).to_be_hidden()
        assert all(url.startswith(origin + "/") for url in urls)
        browser.close()
        server.shutdown()
        print("Dashboard authentication, ordering, filter, refresh and same-origin requests passed")


if __name__ == "__main__":
    verify(Service(":memory:"))
