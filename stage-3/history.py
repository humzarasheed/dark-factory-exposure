"""Sparse end-of-day snapshots. Immutable package lists are shared with scan records."""
import re
from bisect import bisect_left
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


class History:
    def __init__(self, fleet):
        self.records = {d: [] for d in fleet.deployments}
        self.totals = []
        self.ids = {}

    def before_change(self, fleet, dep, day):
        # Snapshot only once before the first change on a day. The day is
        # an exclusive upper bound, so later same-day changes stay together.
        entries = self.records[dep]
        if not day or (entries and entries[-1][0] == day):
            return
        groups = {}
        for aid, opened in fleet.opened[dep].items():
            bit = fleet.bits[aid]
            self.ids[bit] = aid
            eco = fleet.bulletins[aid]["ecosystem"]
            key = eco, opened
            groups[key] = groups.get(key, 0) | bit
        entries.append((day, fleet.deployments[dep].copy(), groups))

    @staticmethod
    def lookup(entries, day):
        i = bisect_left(entries, (day + 1,))
        return entries[i] if i < len(entries) else None

    def snapshot(self, fleet, dep, day, ecosystem):
        entry = self.lookup(self.records[dep], day)
        if entry is None:
            index = fleet.by_ecosystem[ecosystem] if ecosystem else fleet.opened
            return fleet.inventory[dep], index[dep], fleet.opened[dep]
        _, record, groups = entry
        dates = {}
        for (eco, opened), mask in groups.items():
            if ecosystem and eco != ecosystem:
                continue
            while mask:
                bit = mask & -mask
                dates[self.ids[bit]] = opened
                mask ^= bit
        inventory = {package_key(i): i["version"] for i in record["packages"]}
        return inventory, dates, dates

    def deployment_at(self, fleet, dep, query):
        day = as_of(fleet, parse_qs(query, keep_blank_values=True))
        entry = self.lookup(self.records[dep], day)
        return entry[1] if entry else fleet.deployments[dep]
