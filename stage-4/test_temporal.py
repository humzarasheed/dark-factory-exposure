import unittest
import test_service
from service import Service

ADV = "/advisories/a"


class Temporal(unittest.TestCase):
    call = test_service.TestAPI.call
    release = test_service.TestAPI.release
    scan = test_service.TestAPI.scan
    advisory = test_service.TestAPI.advisory

    def setUp(self):
        test_service.TestAPI.setUp(self)
        self.release("1.0.0")
        self.release("2.0.0")
        self.scan(0, "1.0.0")
        self.advisory("a", "2.0.0")

    def rows(self, query=""):
        return self.call("/exposures" + query)["exposures"]

    def test_late_scan_change_continuity(self):
        self.scan(10, "1.0.0")
        self.call("/plans", dict(day=16, slots=0), status=201)
        self.scan(2, "2.0.0")
        self.assertEqual(self.call("/summary")["day"], 16)
        self.assertEqual(self.rows()[0]["opened_day"], 10)
        self.assertEqual(self.rows("?as_of=9"), [])
        self.assertEqual(self.rows("?as_of=9&known=15")[0]["opened_day"], 0)
        self.assertEqual(self.call("/summary?as_of=9&known=15")["risk"], 1350)
        self.assertEqual(self.call("/summary?as_of=9&known=16")["risk"], 0)
        self.assertEqual(self.call("/deployments/d?as_of=8")["deployment"]["last_scan_day"], 2)
        self.assertEqual(self.call("/deployments/d")["deployment"]["last_scan_day"], 10)
        self.call(test_service.SCAN, dict(day=1, packages=[]), "s", 409)
        self.scan(2, "1.0.0")
        self.assertEqual(self.rows()[0]["opened_day"], 2)
        self.assertEqual(self.call("/summary")["risk"], 1350)

    def test_revisions(self):
        self.assertIsNone(self.call(ADV)["advisory"]["amended_day"])
        self.call(ADV+"/amendments", dict(day=9, severity=10), "f")
        self.assertEqual(self.rows()[0]["fix_by"], 180)
        self.assertEqual(self.rows("?as_of=8")[0]["fix_by"], 7)
        self.call(ADV+"/exploited", dict(day=13, since=8), "f")
        self.assertEqual(self.call("/summary?as_of=8")["risk"], 13500)
        self.assertEqual(self.call("/summary?as_of=8&known=12")["risk"], 1350)
        self.assertEqual(self.call("/summary?as_of=9")["risk"], 300)
        self.call(ADV+"/withdrawal", dict(day=15), "f")
        self.assertFalse(self.rows())
        self.assertTrue(self.rows("?as_of=14")[0]["exploited"])
        for action, extra in [("amendments",dict(severity=1)), ("withdrawal",{}), ("exploited",{})]:
            result = self.call(ADV+"/"+action, dict(day=16, **extra), "f", 409)
            self.assertEqual(result["error"]["code"], "withdrawn")
        self.assertEqual(self.call("/summary")["day"], 15)

    def test_moments_and_restart(self):
        for fixed in ("1.0.0","2.0.0"):
            self.call(ADV+"/amendments", dict(day=5, ranges=[
                dict(introduced=None, fixed=fixed)]), "f")
        self.assertEqual(self.rows()[0]["opened_day"], 5)
        self.call(ADV+"/exploited", dict(day=15, since=3), "f")
        self.scan(5, "2.0.0")
        self.scan(8, "1.0.0")
        self.api.db.close()
        self.api = Service(self.path)
        self.call("/_test/import", self.call("/_test/export"), status=204)
        self.assertEqual(self.rows()[0]["opened_day"], 8)
        self.assertEqual(self.rows("?as_of=5"), [])
        self.assertEqual(self.rows("?as_of=5&known=14")[0]["opened_day"], 5)
        self.assertFalse(self.rows("?as_of=5&known=14")[0]["exploited"])

    def test_bad_cutoffs_and_bodies(self):
        for params in ("known=0", "as_of=0&known=1", "as_of=0&known=", "as_of=0&known=-1"):
            for route in ("summary","exposures"):
                self.call("/"+route+"?"+params, status=422)
        for extra in ({},dict(severity=True),dict(ranges=[]),dict(unknown=1)):
            self.call(ADV+"/amendments", dict(day=4, **extra), "f", 422)
        self.call(ADV+"/exploited", dict(day=4,since=5), "f", 422)
        self.call("/advisories",dict(day=1, advisory_id="b",package="p",
            ranges=[dict(introduced=None,fixed=None)],severity=1,likelihood=0),"f",201)
        error = self.call("/advisories/b/exploited", dict(day=4,since=0), "f", 409)
        self.assertEqual(error["error"]["code"], "before_publication")

    def test_acceptance_and_failed_upgrade(self):
        def accept(day, until, token="red", status=201):
            return self.call("/acceptances", dict(day=day, until=until, deployment_id="d",
                                                 advisory_id="a"), token, status)
        def plan(day):
            return self.call("/plans",dict(day=day,slots=1),status=201)["plan"]["upgrades"]
        accept(1, 12, "blue", 404)
        accept(1, 12)
        accept(2, 14, "o")
        accept(3, 5)
        self.assertEqual(self.rows("?as_of=1")[0]["accepted_until"], 12)
        self.assertEqual(self.rows()[0]["accepted_until"], 14)
        self.call(ADV+"/exploited",dict(day=7,since=0),"f")
        self.scan(8, None)
        accept(9, 20, "red", 409)
        self.scan(9, "1.0.0")
        self.assertEqual(plan(14), [])
        self.assertEqual(self.call("/summary"), dict(day=14, open_exposures=1,
                         exploited_open=1, risk=0, overdue=0))
        self.assertEqual(self.rows()[0]["accepted_until"], 14)
        self.assertEqual(len(plan(21)), 1)
        self.assertEqual(len(plan(28)), 1)
        self.assertEqual(self.call("/summary")["risk"], 13500)
        self.assertIsNone(self.rows()[0]["accepted_until"])
        self.assertEqual(self.call("/summary?as_of=14")["risk"], 0)

    def test_migration_boundary(self):
        from service import checksum, encode
        old = self.call(ADV)["advisory"]
        del old["amended_day"], old["withdrawn_day"]
        events = [self.api.events[0]]
        import json
        for raw in self.api.events[1:]:
            event = json.loads(raw)
            event[-1] = 3
            events.append(encode(event))
        events.append(encode(["/plans","o","plan",dict(day=10,slots=0),3]))
        self.call("/_test/import", dict(events=events,sha256=checksum(events)), status=204)
        self.scan(10,"1.0.0")
        self.call(test_service.SCAN,dict(day=9,packages=[]),"s",409)
        self.call("/_test/import", self.call("/_test/export"), status=204)
        self.api.db.close()
        self.api = Service(self.path)
        self.assertEqual(self.call("/summary?as_of=1")["risk"],270)
        self.call("/summary?as_of=1&known=9",status=422)
        self.call("/exposures?as_of=1&known=10")
        _,token,key,body,_ = json.loads(events[-2])
        self.assertEqual(self.call("/advisories", body, token, 201, key), {"advisory":old})

    def test_cached_history_separates_late_scans_and_revisions(self):
        self.scan(5, "1.0.0")
        self.call(test_service.CHANGE, dict(day=10, criticality=4))
        self.assertEqual(self.rows("?as_of=7")[0]["opened_day"], 0)
        self.scan(3, "2.0.0")
        self.call(test_service.CHANGE, dict(day=11, criticality=5))
        self.scan(4, "1.0.0")
        for known, opened in ((11, 4), (9, 0), (10, 5), (11, 4), (9, 0)):
            query = f"?as_of=9&known={known}"
            self.assertEqual(self.rows(query)[0]["opened_day"], opened)
            self.assertEqual(self.call("/summary"+query)["risk"], 1350 if opened == 0 else 270)
        for day, fixed in ((12, "1.0.0"), (13, "2.0.0")):
            self.call(ADV+"/amendments", dict(day=day, ranges=[
                dict(introduced=None, fixed=fixed)]), "f")
        self.scan(14, "1.0.0")
        self.call(test_service.CHANGE, dict(day=15, criticality=3))
        for day in (14, 13, 11, 14):
            self.assertEqual(self.rows(f"?as_of={day}")[0]["opened_day"], 4 if day == 11 else 13)
        self.assertEqual(self.rows("?as_of=12"), [])
