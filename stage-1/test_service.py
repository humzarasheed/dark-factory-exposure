import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import count

from service import Service, encode

SEED = dict(teams=[dict(team_id=t, token=t) for t in ("red", "blue")],
            deployments=[dict(deployment_id=d, team_id=t, criticality=3, windows=[0])
                         for d, t in (("d", "red"), ("e", "blue"))],
            feed_token="f", ops_token="o", scanner_token="s")
SCAN = "/deployments/d/scans"
CHANGE = "/deployments/d/changes"


class TestAPI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = tmp.name + "/db"
        self.api = Service(self.path)
        self.addCleanup(lambda: self.api.db.close())
        self.keys = count()
        self.call("/_test/reset", SEED, status=204)

    def call(self, path, body=None, token="o", status=200, key=None):
        raw = b"" if body is None else encode(body).encode()
        code, response = self.api.request("POST" if raw else "GET", path, token,
                                          key or str(next(self.keys)), raw)
        self.assertEqual(code, status, response)
        return json.loads(response) if response else None

    def release(self, v):
        self.call("/releases", dict(day=0, package="p", version=v), "f", 201)

    def advisory(self, aid, fixed, severity=90):
        self.call("/advisories", dict(day=0, advisory_id=aid, package="p",
                  ranges=[dict(introduced=None, fixed=fixed)], severity=severity,
                  likelihood=0), "f", 201)

    def scan(self, day, v):
        items = [dict(package="p", version=v)] if v else []
        self.call(SCAN, dict(day=day, packages=items), "s")

    def test_precedence_and_scope(self):
        for token, status in (("unknown", 401), ("red", 403), ("s", 404)):
            self.call("/deployments/missing/scans", {}, token, status)
        self.call("/deployments/e", token="red", status=404)
        for v in ("1.02.0", "1.2.0\n", "1.2.1000000000", [], True):
            self.call("/releases", dict(day=0, package="p", version=v), "f", 422)
        self.call(CHANGE, dict(day=1, windows=[True]), status=422)
        self.call(CHANGE, dict(day=1, windows=[1, 1]), status=422)
        self.call("/_test/reset", dict(SEED, extra=True), status=422)
        self.assertEqual(self.call("/summary")["day"], 0)

    def test_replay_and_transfer(self):
        body = dict(day=10, packages=[dict(package="p", version="1.0.0")])
        refusal = self.call(SCAN, body, "s", 409, "a")
        self.release("1.0.0")
        initial = self.call(SCAN, body, "s", 200, "b")
        self.call("/tokens", dict(day=11, role="scanner", token="new"))
        self.call(CHANGE, dict(day=12, criticality=5))
        self.api.db.close()
        self.api = Service(self.path)
        snapshot = self.call("/_test/export")
        self.call("/_test/reset", SEED, status=204)
        self.call("/_test/import", snapshot, status=204)
        snapshot["events"].pop()
        self.call("/_test/import", snapshot, status=422)
        self.assertEqual(self.call("/summary")["day"], 12)
        self.call(SCAN, body, "s", 401, "b")
        self.assertEqual(self.call(SCAN, body, "new", 409, "a"), refusal)
        self.assertEqual(self.call(SCAN, body, "new", 200, "b"), initial)
        self.assertEqual(self.call(SCAN, dict(body, day=9), "new", 409, "b")
                         ["error"]["code"], "idempotency_key_reuse")
        self.call("/tokens", dict(day=12, role="feed", token="s"), status=409)

    def test_deadline_risk_paging(self):
        self.advisory("a", None)
        self.release("1.9.0")
        self.release("1.10.0")
        self.scan(0, "1.9.0")
        self.advisory("b", "1.10.0", 40)
        self.assertTrue(self.call("/exposures?limit=1")["has_more"])
        page = self.call("/exposures?after=d%2Fa", token="red")
        self.assertEqual(page["exposures"][0]["advisory_id"], "b")
        self.assertEqual(self.call("/exposures", token="blue")["exposures"], [])
        self.scan(6, "1.10.0")
        self.call("/advisories/a/exploited", dict(day=7), "f")
        self.assertEqual(self.call("/summary")["risk"], 2700)
        self.call(CHANGE, dict(day=8, criticality=5))
        self.assertEqual(self.call("/summary")["risk"], 22500)
        self.scan(9, None)
        self.scan(10, "1.9.0")
        self.assertEqual(self.call("/exposures")["exposures"][0]["fix_by"], 17)

    def test_plan_loss_and_capacity(self):
        for v in ("1.9.0", "1.10.0", "2.0.0"):
            self.release(v)
        self.advisory("first", "1.10.0")
        self.advisory("second", "2.0.0", 75)
        self.scan(0, "1.9.0")
        self.assertEqual(self.call("/plans", dict(day=1, slots=1), status=201)
                         ["plan"]["upgrades"], [])
        plan = self.call("/plans", dict(day=7, slots=3), status=201)["plan"]
        self.assertEqual(plan["upgrades"], [dict(deployment_id="d", package="p", version="2.0.0")])
        self.assertEqual(self.call("/summary")["open_exposures"], 2)
        # Section 14 picks 1.10.0 and leaves the second exposure open.
        self.scan(7, "1.10.0")
        self.assertEqual(self.call("/summary")["risk"], 225)
        self.scan(7, plan["upgrades"][0]["version"])
        self.assertEqual(self.call("/summary")["risk"], 0)

    def test_summary_invalidation(self):
        self.release("1.0.0")
        self.scan(0, "1.0.0")
        self.assertEqual(self.call("/summary")["risk"], 0)
        self.advisory("a", None)
        self.assertEqual(self.call("/summary")["risk"], 270)
        self.call("/advisories/a/exploited", dict(day=0), "f")
        self.assertEqual(self.call("/summary")["risk"], 2700)
        self.call(CHANGE, dict(day=0, criticality=1))
        self.assertEqual(self.call("/summary")["risk"], 900)
        self.call("/plans", dict(day=8, slots=0), status=201)
        self.assertEqual(self.call("/summary")["risk"], 4500)
        self.scan(8, None)
        self.assertEqual(self.call("/summary")["risk"], 0)

    def test_summary_matches_exposure_recount(self):
        def recount(day):
            rows = self.call("/exposures")["exposures"]
            risk = 0
            for row in rows:
                dep = self.call("/deployments/" + row["deployment_id"])["deployment"]
                adv = self.call("/advisories/" + row["advisory_id"])["advisory"]
                risk += (dep["criticality"] * adv["severity"]
                         * (10 if row["exploited"] else 1) * (5 if row["overdue"] else 1))
            self.assertEqual(self.call("/summary"), dict(
                day=day, open_exposures=len(rows), risk=risk,
                overdue=sum(r["overdue"] for r in rows),
                exploited_open=sum(r["exploited"] for r in rows)))

        self.release("1.0.0")
        self.release("2.0.0")
        self.scan(0, "1.0.0")
        for severity in (0, 40, 70, 90, 99):
            self.advisory(str(severity), "2.0.0" if severity == 90 else None, severity)
        self.call("/deployments/e/scans", dict(day=1, packages=[
            dict(package="p", version="1.0.0")]), "s")
        recount(1)
        self.call("/advisories/90/exploited", dict(day=8), "f")
        recount(8)
        self.call(CHANGE, dict(day=31, criticality=5))
        recount(31)
        self.scan(32, "2.0.0")
        recount(32)
        self.scan(90, "1.0.0")
        recount(90)
        self.scan(180, None)
        recount(180)
        self.api.db.close()
        self.api = Service(self.path)
        recount(180)

    def test_concurrent_plan(self):
        def plan(i):
            return self.api.request("POST", "/plans", "o", str(i % 5), b'{"day":1,"slots":0}')
        with ThreadPoolExecutor(50) as pool:
            replies = list(pool.map(plan, range(50)))
        self.assertEqual(sum(code == 201 for code, _ in replies), 10)
        self.assertEqual(len(set(replies)), 2)
        self.assertEqual(len(self.api.events), 6)
