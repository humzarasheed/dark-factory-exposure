"""Compare generated plans against every extension on small deployments."""
import itertools
import random
import unittest

from fleet import Fleet
from test_service import SEED


class Search(unittest.TestCase):
    def test_exhaustive_extensions(self):
        rng = random.Random(447)
        names = "abcd"
        for trial in range(100):
            fleet = Fleet(SEED)
            edges = {}
            for name, v in itertools.product(names, range(1, 4)):
                needs = {}
                for other in names:
                    if other != name and rng.random() < .35:
                        lo = rng.randrange(1, 4)
                        needs[other] = lo, rng.randrange(lo+1, 5)
                edges[name, v] = needs
                fleet.releases(None, dict(day=0, package=name, ecosystem="heron", version=str(v),
                    requires=[dict(package=q, range=dict(introduced=str(a), fixed=str(b)))
                              for q, (a,b) in needs.items()]))
            vulnerable = set(rng.sample(names, rng.randint(1, len(names))))
            for name in vulnerable:
                fleet.advisories(None, dict(day=0, package=name, ecosystem="heron",
                    advisory_id=name, severity=80, likelihood=0,
                    ranges=[dict(introduced=None, fixed="2")]))
            for d in "de":
                fleet.scans(d, dict(day=0, packages=[
                    dict(package=p, ecosystem="heron", version="1") for p in names]))

            def valid(values):
                for p, v in values.items():
                    for q, (lo, hi) in edges[p,v].items():
                        if (v > 1 or values[q] > 1) and not lo <= values[q] < hi:
                            return False
                return True

            slots = rng.randint(1, 4)
            plan = fleet.choose(0, slots)
            used = {(u["package"], int(u["version"])) for u in plan}
            self.assertLessEqual(len(used), slots)
            for dep in "de":
                fixed = {u["package"]: int(u["version"]) for u in plan if u["deployment_id"] == dep}
                self.assertTrue(valid({**dict.fromkeys(names, 1), **fixed}), trial)
                if len(used) == slots:
                    continue
                for combo in itertools.product((1,2,3), repeat=len(names)):
                    values = dict(zip(names, combo))
                    if not fixed.items() <= values.items():
                        continue
                    extra = {(p,v) for p,v in values.items() if p not in fixed and v > 1}
                    if len(extra | used) <= slots and any(p in vulnerable for p,v in extra):
                        self.assertFalse(valid(values), (trial, plan, values))
