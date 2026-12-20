import test_service
from service import Service


def edge(name, start=None, end=None):
    return dict(package=name, range=dict(introduced=start, fixed=end))


class Dependencies(test_service.unittest.TestCase):
    setUp = test_service.TestAPI.setUp
    call = test_service.TestAPI.call

    def release(self, name, v="1", edges=None, status=201):
        body = dict(ecosystem="heron", package=name, version=v, day=0)
        if edges is not None:
            body["requires"] = edges
        result = self.call("/releases", body, "f", status)
        if status == 201:
            self.assertEqual(result["release"]["requires"], edges or [])

    def scan(self, names, day=0, dep="d"):
        items = [dict(package=p, ecosystem="heron", version="1.0") for p in names]
        self.call(f"/deployments/{dep}/scans", dict(day=day, packages=items), "s")

    def advisory(self, name):
        self.call("/advisories", dict(day=0, advisory_id=name, ecosystem="heron",
                  package=name, ranges=[dict(introduced=None, fixed="2")],
                  severity=90, likelihood=0), "f", 201)

    def test_validation(self):
        for bad in ([edge("a")], [edge("b")]*2, [edge("b","2","2.0")],
                    [edge("b","1-rc")], [dict(edge("b"), extra=True)],
                    [edge(str(i)) for i in range(11)], {}):
            self.release("a", edges=bad, status=422)

    def test_history_and_cycles(self):
        self.release("a", edges=[edge("b")])
        self.release("b", edges=[edge("a")])
        self.release("z", edges=[edge("b", "3")])
        self.release("c", edges=[edge("a"), edge("b")])
        self.advisory("a")
        self.scan("ab")
        self.scan("abc", 2)
        self.scan("abcz", 2)
        self.call("/advisories/a/exploited", dict(day=4), "f")
        self.call("/deployments/d/changes", dict(day=5, criticality=5))
        self.scan("", 10)
        self.scan("a", 11)
        self.api.db.close()
        self.api = Service(self.path)
        snapshot = self.call("/_test/export")
        self.call("/_test/import", snapshot, status=204)
        for day, roots, risk in [(0, [], 270), (1, [], 270), (2, ["c","z"], 270),
                                 (4, ["c","z"], 2700), (7, ["c","z"], 4500),
                                 (8, ["c","z"], 22500), (10, None, 0), (11, ["a"], 4500)]:
            rows = self.call(f"/exposures?as_of={day}&ecosystem=heron", token="red")["exposures"]
            self.assertEqual(rows[0]["via"] if rows else None, roots)
            summary = self.call(f"/summary?as_of={day}")
            self.assertEqual((summary["day"], summary["risk"]), (day, risk))
            dep = self.call(f"/deployments/d?as_of={day}")["deployment"]
            self.assertEqual(dep["criticality"], 3 if day < 5 else 5)
            if rows:
                self.assertEqual(rows[0]["opened_day"], 11 if day == 11 else 0)
                self.assertEqual(rows[0]["exploited"], day >= 4)
        for endpoint in ("summary","deployments/d","exposures"):
            for bad in ("12", "-1", "1.0", ""):
                self.call(f"/{endpoint}?as_of={bad}", status=422)

    def plan(self, day, slots):
        result = self.call("/plans", dict(day=day, slots=slots), status=201)
        return {(u["deployment_id"], u["package"]): u["version"]
                for u in result["plan"]["upgrades"]}

    def test_simultaneous_and_shared(self):
        self.release("lib")
        self.release("lib", "2")
        self.release("lib", "3")
        for p in ("api", "worker"):
            self.release(p, edges=[edge("lib", end="2")])
            self.release(p, "2", [edge("lib", "2", "3" if p == "worker" else None)])
        self.advisory("lib")
        for dep in "de":
            self.scan(["lib","api","worker"], dep=dep)
        self.assertEqual(self.plan(0, 2), {})
        self.assertEqual(self.plan(7, 3), {(d,p): "2" for d in "de" for p in ("lib","api","worker")})

    def test_cycle_outgoing_and_missing(self):
        self.release("x")
        self.release("y")
        self.release("x","3",[edge("missing")])
        self.release("x","2",[edge("y","2")])
        self.release("y","3",[edge("x","3")])
        self.release("y","2",[edge("x","2")])
        self.advisory("x")
        self.scan("xy")
        self.assertEqual(self.plan(0, 2), {("d","x"): "2", ("d","y"): "2"})

    def test_migration_floor_and_receipts(self):
        from service import checksum, encode
        release = dict(package="p", ecosystem="heron", version="1", day=3)
        events = [encode(test_service.SEED), encode(["/releases","f","old",release,2])]
        self.call("/_test/import", dict(events=events, sha256=checksum(events)), status=204)
        self.scan("p", 5)
        self.api.db.close()
        self.api = Service(self.path)
        self.call("/_test/import", self.call("/_test/export"), status=204)
        self.assertEqual(self.call("/releases", release, "f", 201, "old"), {"release": release})
        for path in ("/summary", "/exposures", "/deployments/d"):
            self.call(path+"?as_of=2", status=422)
            self.call(path+"?as_of=3")
            self.call(path+"?as_of=4")
        self.assertEqual(self.call("/deployments/d?as_of=4")["deployment"]["packages"], [])

    def test_plain_capacity_and_unrelated_broken_edge(self):
        for p in "abc":
            for v in ("1.0.0", "2.0.0"):
                edges = [edge("absent")] if p == "c" else []
                self.call("/releases", dict(package=p, version=v, day=0, requires=edges), "f", 201)
            self.call("/advisories", dict(day=0, advisory_id=p, package=p, severity=90,
                      likelihood=0, ranges=[dict(introduced=None, fixed="2.0.0")]), "f", 201)
        for d in "de":
            self.call(f"/deployments/{d}/scans", dict(day=0, packages=[
                dict(package=p, version="1.0.0") for p in "abc"]), "s")
        self.assertEqual(len(self.plan(0, 3)), 3)
        self.assertEqual(len(self.plan(7, 5)), 4)

    def test_wide_bundle_with_impossible_dependency(self):
        import time
        children = "abcdefghij"
        self.release("p")
        self.release("p", "2", [edge(p, "2") for p in children])
        for p in children:
            self.release(p)
            for v in range(2, 6):
                self.release(p, str(v), [edge("absent")] if p == "j" else [])
        self.scan("p" + children)
        self.advisory("p")
        start = time.perf_counter()
        self.assertEqual(self.plan(0, 11), {})
        self.assertLess(time.perf_counter() - start, 1)
        self.call("/releases", dict(day=1, ecosystem="heron", package="j", version="6"), "f", 201)
        plan = self.plan(7, 11)
        self.assertEqual(len(plan), 11)
        self.assertEqual(plan["d", "j"], "6")

    def test_mandatory_downstream_slot(self):
        import time
        children = "abcdefghij"
        self.release("p")
        self.release("p", "2", [edge(p, "2") for p in children])
        for p in children:
            self.release(p)
            for v in range(2, 6):
                self.release(p, str(v), [edge("k", "2")] if p == "j" else [])
        self.release("k")
        self.release("k", "2")
        self.advisory("p")
        for dep in "de":
            self.scan("pk" + children, dep=dep)
        start = time.perf_counter()
        self.assertEqual(self.plan(0, 11), {})
        self.assertLess(time.perf_counter() - start, 1)
        self.assertEqual(len(self.plan(7, 12)), 24)

    def test_avoidable_downstream_slot(self):
        self.release("p")
        self.release("p", "2", [edge("a", "2"), edge("b", "2")])
        for p in "abk":
            self.release(p)
            self.release(p, "2")
        self.release("b", "3", [edge("k", "2")])
        self.advisory("p")
        self.scan("pabk")
        plan = self.plan(0, 3)
        self.assertEqual(plan, {("d", p): "2" for p in "pab"})
