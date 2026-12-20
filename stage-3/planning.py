"""Complete a proposed fix by following incompatible edges in both directions."""
from collections import defaultdict

from validation import package_key, version


def holds(bounds, number):
    lo, hi = bounds
    return number is not None and (lo is None or number >= lo) and (hi is None or number < hi)


class Deployment:
    def __init__(self, fleet, dep):
        self.fleet = fleet
        self.dep = dep
        self.current = {p: version(p[0], v) for p, v in fleet.inventory[dep].items()}
        self.incoming = defaultdict(dict)
        for parent, v in self.current.items():
            for child, bounds in fleet.requirements.get((parent, v), {}).items():
                self.incoming[child][parent] = bounds
        self.fixed = {}
        self.domains = {}

    def slot(self, p, v):
        return p, v, self.dep if p[0] == "plain" else None

    def targets(self, p):
        if p not in self.domains:
            self.domains[p] = sorted((v for v in self.fleet.matches[p]
                                      if v > self.current[p] and (p, v) not in self.fleet.yanked),
                                     reverse=True)
        return self.domains[p]

    def forced(self, p, v, chosen):
        """An incompatible unchanged neighbor must move. A fixed conflict is final."""
        needed = set()
        for child, bounds in self.fleet.requirements.get((p, v), {}).items():
            if child not in self.current:
                return None
            if not holds(bounds, chosen.get(child, self.current[child])):
                if child in chosen:
                    return None
                needed.add(child)
        for parent, bounds in self.incoming[p].items():
            if parent not in chosen and not holds(bounds, v):
                needed.add(parent)
        # Upgraded parents may introduce new edges or remove an old one.
        for parent, target in chosen.items():
            bounds = self.fleet.requirements.get((parent, target), {}).get(p)
            if bounds and not holds(bounds, v):
                return None
        return needed

    def extend(self, root, preferred, used, shared, budget):
        # Each branch fixes one more package. Every valid completion must
        # change every forced neighbor, so unrelated packages need no search.
        def visit(chosen, pending, remaining):
            if not pending:
                return chosen
            if len(pending) > remaining + len(shared & pending):
                return None
            p = min(pending, key=lambda k: (len(self.targets(k)), k))
            candidates = self.targets(p)
            if p == root:
                active = self.fleet.masks[p][self.current[p]]
                candidates = [v for v in candidates if active & ~self.fleet.masks[p][v]]
                candidates.sort(key=lambda v: v != preferred)
            for v in candidates:
                cost = int(self.slot(p, v) not in used)
                if cost > remaining:
                    continue
                forced = self.forced(p, v, chosen)
                if forced is None:
                    continue
                result = visit({**chosen, p: v}, (pending - {p}) | forced, remaining - cost)
                if result is not None:
                    return result
            return None

        return visit(self.fixed, {root}, budget)


def compatible_plan(fleet, proposals, slots):
    deployments = {}
    used = set()
    shared = set()
    upgrades = []
    # A newly shared slot can make a previously unaffordable bundle fit.
    # Repeat until no new bundle fits, including free additions at capacity.
    while True:
        before = len(used)
        for proposal in proposals:
            dep = proposal["deployment_id"]
            p = package_key(proposal)
            if len(used) == slots and p not in shared:
                continue
            if dep not in deployments:
                deployments[dep] = Deployment(fleet, dep)
            state = deployments[dep]
            if p in state.fixed:
                continue
            preferred = version(p[0], proposal["version"])
            bundle = state.extend(p, preferred, used, shared, slots - len(used))
            if bundle is None:
                continue
            for pkg, v in bundle.items():
                if pkg not in state.fixed:
                    used.add(state.slot(pkg, v))
                    if pkg[0] != "plain":
                        shared.add(pkg)
                    upgrades.append(dict(deployment_id=dep, ecosystem=pkg[0], package=pkg[1],
                                         version=fleet.spellings[pkg][v]))
            state.fixed = bundle
        if len(used) == before:
            return upgrades
