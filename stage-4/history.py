"""Effective-time scans, advisory revisions and knowledge cutoffs."""
import re
from bisect import bisect_left, insort
from collections import OrderedDict, defaultdict
from functools import lru_cache
from urllib.parse import parse_qs

from validation import package_key, require, version


def as_of(fleet, params):
    if "as_of" not in params:
        return fleet.day
    values = params["as_of"]
    require(len(values) == 1 and re.fullmatch("[0-9]+", values[0]))
    day = int(values[0])
    require(fleet.floor <= day <= fleet.day)
    return day


def origins(requirements, inventory):
    # A requirement is an edge even if its version constraint fails.
    graph = {p: inventory.keys() & requirements.get((p, version(p[0], v)), {}).keys()
             for p, v in inventory.items()}
    roots = set(graph).difference(*graph.values())
    via = {p: [] for p in inventory}
    for root in sorted(roots):
        stack, seen = [root], set()
        while stack:
            node = stack.pop()
            if node not in seen:
                via[node].append(root[1])
                seen.add(node)
                stack.extend(graph[node])
    return via


def read_days(fleet, params):
    day = as_of(fleet, params)
    if "known" not in params:
        return day, fleet.day
    values = params["known"]
    require("as_of" in params and len(values) == 1 and re.fullmatch("[0-9]+", values[0]))
    known = int(values[0])
    require(max(day, fleet.migration_day) <= known <= fleet.day)
    return day, known


def affected(advisory, v):
    eco = advisory["ecosystem"]
    return advisory["withdrawn_day"] is None and any(
        (r["introduced"] is None or version(eco, r["introduced"]) <= v)
        and (r["fixed"] is None or v < version(eco, r["fixed"]))
        for r in advisory["ranges"])


class History:
    def __init__(self, fleet):
        self.sequence = 0
        self.settings = {d: [(0, record.copy())] for d, record in fleet.deployments.items()}
        self.scans = defaultdict(list)
        self.late = defaultdict(list)
        self.revision_moments = []
        self.checkpoints = OrderedDict()
        self.revisions = defaultdict(list)
        self.by_package = defaultdict(list)
        self.coverage = defaultdict(dict)
        self.ids = {}
        self.flagged_at = {}
        self.totals = []
        self.corrected_from = None
        self.summaries = {}
        # Scope the cache to this fleet. Each version's coverage changes
        # only by appending revisions, so earlier index slices remain valid.
        self.advance = lru_cache(maxsize=8192)(self._advance)

    def correction(self, day):
        if self.corrected_from is None or self.corrected_from > day:
            self.corrected_from = day
        self.summaries.clear()

    def revise(self, fleet, adv, day):
        self.sequence += 1
        aid = adv["advisory_id"]
        pkg = package_key(adv)
        self.ids[fleet.bits[aid]] = aid
        self.revision_moments.append((day, self.sequence))
        self.revisions[aid].append((day, adv))
        self.by_package[pkg].append(((day, self.sequence), fleet.bits[aid], adv))
        self.coverage.pop(pkg, None)

    def advisory(self, aid, day):
        entries = self.revisions[aid]
        return entries[bisect_left(entries, (day + 1,)) - 1][1]

    def exploited(self, fleet, aid, day, known):
        since = fleet.bulletins[aid]["exploited_day"]
        return since is not None and since <= day and self.flagged_at[aid] <= known

    def scan(self, fleet, dep, day, items):
        self.sequence += 1
        learned = max(day, fleet.day)
        insort(self.scans[dep], ((day, self.sequence), learned, items))
        if day < learned:
            self.late[dep].append((learned, self.sequence))
            self.correction(day)

    def deployment_at(self, fleet, dep, query):
        day = as_of(fleet, parse_qs(query, keep_blank_values=True))
        if day == fleet.day:
            return fleet.deployments[dep]
        settings = self.settings[dep]
        record = settings[bisect_left(settings, (day + 1,)) - 1][1]
        scans = self.scans[dep]
        i = bisect_left(scans, ((day + 1,),))
        if not i:
            return dict(record, packages=[], last_scan_day=None)
        moment, _, items = scans[i-1]
        return dict(record, packages=items, last_scan_day=moment[0])

    def masks(self, pkg, v):
        # Cache changes of coverage by version, independent of scan order.
        cache = self.coverage[pkg]
        if v not in cache:
            mask = 0
            changes = []
            for moment, bit, adv in self.by_package[pkg]:
                updated = mask | bit if affected(adv, v) else mask & ~bit
                if updated != mask:
                    changes.append((moment, updated))
                    mask = updated
            cache[v] = changes
        return cache[v]

    def _advance(self, pkg, v, day, start, stop, prior):
        changes = self.masks(pkg, v)
        previous = dict(prior)
        mask = changes[start-1][1] if start else 0
        for when, active in [((day, 0), mask), *changes[start:stop]]:
            retained = {}
            added = active
            for opened, bits in previous.items():
                if bits & active:
                    retained[opened] = bits & active
                    added &= ~bits
            if added:
                retained[when[0]] = retained.get(when[0], 0) | added
            previous = retained
        return tuple(previous.items())

    def _covered(self, inventory, prior, moment, end):
        """Apply initial coverage at moment, followed by revisions before end."""
        groups = {}
        for pkg, spelling in inventory.items():
            if pkg not in self.by_package:
                continue
            v = version(pkg[0], spelling)
            changes = self.masks(pkg, v)
            if changes:
                start = bisect_left(changes, (moment,))
                stop = bisect_left(changes, (end,))
                updated = self.advance(pkg, v, moment[0], start, stop, prior.get(pkg, ()))
                if updated:
                    groups[pkg] = updated
        return groups

    def _through(self, inventory, groups, moment, end):
        i = bisect_left(self.revision_moments, moment)
        if i == len(self.revision_moments) or self.revision_moments[i] >= end:
            return groups
        return self._covered(inventory, groups, moment, end)

    def groups(self, dep, day, known, ecosystem=None):
        # Scan sequence numbers are globally unique. A late arrival can change
        # an earlier prefix, so include the number of visible late scans too.
        epoch = bisect_left(self.late[dep], (known + 1,))
        scans = self.scans[dep]
        stop = bisect_left(scans, ((day + 1,),))
        pending = []
        inventory, groups, last = {}, {}, None
        for i in range(stop - 1, -1, -1):
            moment, learned, items = scans[i]
            if learned > known:
                continue
            key = moment[1], epoch
            if key in self.checkpoints:
                self.checkpoints.move_to_end(key)
                inventory, groups = self.checkpoints[key]
                last = moment
                break
            pending.append((key, moment, items))

        for key, moment, items in reversed(pending):
            if last is not None:
                groups = self._through(inventory, groups, last, moment)
            inventory = {package_key(item): item["version"] for item in items}
            groups = self._covered(inventory, groups, moment, moment)
            self.checkpoints[key] = inventory, groups
            if len(self.checkpoints) > 4096:
                self.checkpoints.popitem(last=False)
            last = moment
        if last is not None:
            groups = self._through(inventory, groups, last, (day + 1, 0))
        if ecosystem:
            groups = {pkg: values for pkg, values in groups.items() if pkg[0] == ecosystem}
        return inventory, groups

    def reconstruct(self, dep, day, known, ecosystem=None):
        inventory, groups = self.groups(dep, day, known, ecosystem)
        dates = {}
        for group in groups.values():
            for opened, mask in group:
                while mask:
                    bit = mask & -mask
                    dates[self.ids[bit]] = opened
                    mask ^= bit
        return inventory, dates

    def snapshot(self, fleet, dep, day, known, ecosystem):
        if day == fleet.day:
            index = fleet.by_ecosystem[ecosystem] if ecosystem else fleet.opened
            return fleet.inventory[dep], index[dep], fleet.opened[dep]
        inventory, dates = self.reconstruct(dep, day, known, ecosystem)
        return inventory, dates, dates
