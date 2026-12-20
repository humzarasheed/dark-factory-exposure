"""Complete a proposed fix by following incompatible edges in both directions."""
from bisect import bisect_left
from collections import defaultdict

from validation import package_key, version


def holds(bounds, number):
    lo, hi = bounds
    return number is not None and (lo is None or number >= lo) and (hi is None or number < hi)


def supported_targets(fleet, current):
    """Remove releases that cannot work even with unlimited slots."""
    domains = {p: sorted(v for v in fleet.matches[p]
                         if v > installed and (p, v) not in fleet.yanked)
               for p, installed in current.items()}

    def possible(child, bounds):
        if child not in current:
            return False
        if holds(bounds, current[child]):
            return True
        values = domains[child]
        start, end = bounds
        i = bisect_left(values, start) if start else 0
        return i < len(values) and (end is None or values[i] < end)

    # Tighten to a fixed point. An unsupported child can in turn rule out
    # its parents. Cyclic choices survive until the simultaneous search.
    changed = True
    while changed:
        changed = False
        for p, values in domains.items():
            allowed = [v for v in values if all(
                possible(child, bounds)
                for child, bounds in fleet.requirements.get((p, v), {}).items())]
            if len(allowed) < len(values):
                domains[p] = allowed
                changed = True
    return {p: tuple(reversed(values)) for p, values in domains.items()}


class Deployment:
    def __init__(self, fleet, dep, cache, ignored):
        self.ignored = ignored
        self.fleet = fleet
        self.dep = dep
        self.current = {p: version(p[0], v) for p, v in fleet.inventory[dep].items()}
        self.incoming = defaultdict(dict)
        for parent, v in self.current.items():
            for child, bounds in fleet.requirements.get((parent, v), {}).items():
                self.incoming[child][parent] = bounds
        self.fixed = {}
        signature = frozenset(self.current.items())
        if signature not in cache:
            cache[signature] = supported_targets(fleet, self.current)
        self.domains = cache[signature]

    def slot(self, p, v):
        return p, v, self.dep if p[0] == "plain" else None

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

    @staticmethod
    def propagate(pending, viable, shared, remaining):
        """Expand mandatory neighbors and remove unaffordable choices to a fixed point."""
        options = {}
        required = set(pending)
        while True:
            for p in required - options.keys():
                options[p] = list(viable(p))
                if not options[p]:
                    return None

            # Every required package consumes a distinct slot on this deployment
            # unless a compatible target already owns a shared slot elsewhere.
            minimum = {p: min(cost for _, cost, _ in choices)
                       for p, choices in options.items()}
            spare = remaining - sum(minimum.values())
            if spare < 0:
                return None

            changed = False
            downstream = set()
            for p, choices in options.items():
                affordable = []
                common = None
                for v, cost, forced in choices:
                    extra = forced - required
                    if cost - minimum[p] + len(extra - shared) > spare:
                        continue
                    affordable.append((v, cost, forced))
                    common = extra if common is None else common & extra
                if not affordable:
                    return None
                if len(affordable) < len(choices):
                    options[p] = affordable
                    changed = True
                # Branch-specific neighbors remain optional until a version
                # is chosen. Only their intersection is safe to require now.
                downstream.update(common)
            if not changed and not downstream:
                return options
            required.update(downstream)

    def extend(self, root, preferred, used, shared, budget):
        # Each branch fixes one more package. Every valid completion must
        # change every forced neighbor, so unrelated packages need no search.
        def visit(chosen, pending, remaining):
            if not pending:
                return chosen
            if len(pending) > remaining + len(shared & pending):
                return None
            # Check every required package before committing to a branch.
            # Select the smallest remaining domain under the current choices.
            def viable(p):
                candidates = self.domains[p]
                if p == root:
                    active = self.fleet.masks[p][self.current[p]] & ~self.ignored
                    candidates = [v for v in candidates if active & ~self.fleet.masks[p][v]]
                    candidates.sort(key=lambda v: v != preferred)
                for v in candidates:
                    cost = int(self.slot(p, v) not in used)
                    if cost > remaining:
                        continue
                    forced = self.forced(p, v, chosen)
                    if forced is not None:
                        yield v, cost, forced

            if len(pending) == 1:
                p = next(iter(pending))
                choices = viable(p)
            else:
                options = self.propagate(pending, viable, shared, remaining)
                if options is None:
                    return None
                pending = set(options)
                p = min(pending, key=lambda k: (len(options[k]), k))
                choices = options[p]
            for v, cost, forced in choices:
                result = visit({**chosen, p: v}, (pending - {p}) | forced, remaining - cost)
                if result is not None:
                    return result
            return None

        return visit(self.fixed, {root}, budget)


def compatible_plan(fleet, proposals, slots, ignored):
    deployments = {}
    cache = {}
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
                deployments[dep] = Deployment(fleet, dep, cache, ignored[dep])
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
