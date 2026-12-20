"""Current fleet projection. Only scans replace inventory."""
import re
from collections import defaultdict
from urllib.parse import parse_qs

from planning import compatible_plan
from history import History, as_of, origins
from validation import ECOSYSTEMS, identifier, package_key, require, version


def affected(advisory, v):
    eco = advisory["ecosystem"]
    return any((r["introduced"] is None or version(eco, r["introduced"]) <= v)
               and (r["fixed"] is None or v < version(eco, r["fixed"]))
               for r in advisory["ranges"])


def grace(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


class Fleet:
    def __init__(self, seed):
        self.day = 0
        self.by_deadline = {}
        self.credentials = {(r, None): seed[r + "_token"] for r in ("feed", "scanner", "ops")}
        self.credentials.update({("team", t["team_id"]): t["token"] for t in seed["teams"]})
        self.callers = {token: caller for caller, token in self.credentials.items()}
        self.used = set(self.callers)
        self.deployments = {d["deployment_id"]: dict(d, packages=[], last_scan_day=None)
                            for d in seed["deployments"]}
        self.inventory = {d: {} for d in self.deployments}
        self.opened = {d: {} for d in self.deployments}
        self.by_ecosystem = {eco: {d: set() for d in self.deployments} for eco in ECOSYSTEMS}
        self.bulletins = {}
        # Index each released version by the advisory ids it falls under.
        self.matches = defaultdict(dict)
        self.bits = {}
        self.masks = defaultdict(dict)
        self.spellings = defaultdict(dict)
        self.yanked = set()
        self.frozen = defaultdict(list)
        self.planned = set()
        self.retries = {}
        self.floor = 0
        self.history = History(self)
        self.requirements = {}

    def deployment_at(self, dep, query):
        return self.history.deployment_at(self, dep, query)

    def check_path(self, caller, action, target):
        if action in ("deployment", "changes", "scans", "exposures") and target is not None:
            dep = self.deployments.get(target)
            require(dep and (caller[0] != "team" or dep["team_id"] == caller[1]), 404, "not_found")
        if action in ("advisory", "exploited"):
            require(target in self.bulletins, 404, "not_found")

    def apply(self, caller, action, target, body):
        day = body["day"]
        require(day >= self.day, 409, "stale_time")
        if action == "freezes":
            target = body["deployment_id"]
            self.check_path(caller, "deployment", target)
        if day > self.day:
            previous = self.by_deadline.copy()
        reply = getattr(self, action)(target, body)
        if day > self.day:
            self.history.totals.append((day, previous))
        self.day = day
        return reply

    def releases(self, _, body):
        pkg = package_key(body)
        v = version(pkg[0], body["version"])
        require(v not in self.matches[pkg], 409, "already_released")
        self.matches[pkg][v] = {a for a, adv in self.bulletins.items()
                                if package_key(adv) == pkg and affected(adv, v)}
        self.masks[pkg][v] = sum(self.bits[a] for a in self.matches[pkg][v])
        self.spellings[pkg][v] = body["version"]
        edges = body.get("requires", [])
        if edges:
            self.requirements[pkg, v] = {
                (pkg[0], edge["package"]): tuple(
                    version(pkg[0], bound) if bound else None
                    for bound in (edge["range"]["introduced"], edge["range"]["fixed"]))
                for edge in edges}
        return 201, {"release": dict(body, ecosystem=pkg[0], requires=edges)}

    def yanks(self, _, body):
        pkg = package_key(body)
        v = version(pkg[0], body["version"])
        require(v in self.spellings.get(pkg, {}), 409, "unknown_release")
        require((pkg, v) not in self.yanked, 409, "already_yanked")
        self.yanked.add((pkg, v))
        return 200, {"yank": dict(body, ecosystem=pkg[0], version=self.spellings[pkg][v])}

    def freezes(self, dep, body):
        self.frozen[dep].append((body["from"], body["until"]))
        return 201, {"freeze": body}

    def advisories(self, _, body):
        aid, pkg = body["advisory_id"], package_key(body)
        require(aid not in self.bulletins, 409, "already_exists")
        adv = dict(body, ecosystem=pkg[0], published_day=body["day"], exploited_day=None)
        del adv["day"]
        self.bits[aid] = 1 << len(self.bits)
        self.bulletins[aid] = adv
        for v, ids in self.matches[pkg].items():
            if affected(adv, v):
                ids.add(aid)
                self.masks[pkg][v] |= self.bits[aid]
        for dep, packages in self.inventory.items():
            if pkg in packages and aid in self.matches[pkg][version(pkg[0], packages[pkg])]:
                self.history.before_change(self, dep, body["day"])
                self.opened[dep][aid] = body["day"]
                self.by_ecosystem[pkg[0]][dep].add(aid)
                self._account(dep, aid, 1)
        return 201, {"advisory": adv}

    def exploited(self, aid, body):
        adv = self.bulletins[aid]
        require(adv["exploited_day"] is None, 409, "already_exploited")
        affected_deps = [d for d, dates in self.opened.items() if aid in dates]
        for dep in affected_deps:
            self._account(dep, aid, -1)
        self.bulletins[aid] = dict(adv, exploited_day=body["day"])
        for dep in affected_deps:
            self._account(dep, aid, 1)
        return 200, {"advisory": self.bulletins[aid]}

    def tokens(self, _, body):
        caller = body.get("role", "team"), body.get("team_id")
        require(caller in self.credentials, 404, "not_found")
        token = body["token"]
        require(token not in self.used, 409, "token_taken")
        del self.callers[self.credentials[caller]]
        self.used.add(token)
        self.credentials[caller] = token
        self.callers[token] = caller
        return 200, {"token": {k: v for k, v in body.items() if k != "token"}}

    def scans(self, dep, body):
        items = [dict(i, ecosystem=package_key(i)[0]) for i in body["packages"]]
        packages = {package_key(i): i["version"] for i in items}
        previous = self.opened[dep]
        current = {}
        for pkg, spelling in packages.items():
            v = version(pkg[0], spelling)
            require(v in self.matches.get(pkg, {}), 409, "unknown_release")
            for aid in self.matches[pkg][v]:
                current[aid] = previous.get(aid, body["day"])
        self.history.before_change(self, dep, body["day"])
        for aid in previous.keys() - current.keys():
            self.by_ecosystem[self.bulletins[aid]["ecosystem"]][dep].remove(aid)
            self._account(dep, aid, -1)
        self.inventory[dep] = packages
        self.opened[dep] = current
        for aid in current.keys() - previous.keys():
            self.by_ecosystem[self.bulletins[aid]["ecosystem"]][dep].add(aid)
            self._account(dep, aid, 1)
        record = self.deployments[dep]
        record.update(last_scan_day=body["day"],
                      packages=sorted(items, key=package_key))
        return 200, {"deployment": record}

    def changes(self, dep, body):
        record = self.deployments[dep]
        self.history.before_change(self, dep, body["day"])
        reweight = body.get("criticality", record["criticality"]) != record["criticality"]
        if reweight:
            for aid in self.opened[dep]:
                self._account(dep, aid, -1)
        record.update({k: v for k, v in body.items() if k != "day"})
        if reweight:
            for aid in self.opened[dep]:
                self._account(dep, aid, 1)
        return 200, {"deployment": record}

    def exposures(self, caller, query):
        params = parse_qs(query, keep_blank_values=True)
        selected = params.get("deployment_id", [None])[0]
        self.check_path(caller, "exposures", selected)
        ecosystem = params.get("ecosystem", [None])[0]
        require(ecosystem is None or ecosystem in ECOSYSTEMS)
        limit = params.get("limit", ["100"])[0]
        require(re.fullmatch("[0-9]+", limit) and 1 <= int(limit) <= 500)
        cursor = ("", "")
        if "after" in params:
            cursor = tuple(params["after"][0].split("/"))
            require(len(cursor) == 2)
            for part in cursor:
                identifier(part)
        day = as_of(self, params)
        rows = []
        for dep in sorted(self.deployments):
            if selected and selected != dep or dep < cursor[0]:
                continue
            if caller[0] == "team" and self.deployments[dep]["team_id"] != caller[1]:
                continue
            inventory, ids, dates = self.history.snapshot(self, dep, day, ecosystem)
            via = None
            for aid in sorted(ids):
                if (dep, aid) <= cursor:
                    continue
                adv = self.bulletins[aid]
                pkg = package_key(adv)
                if len(rows) == int(limit):
                    return dict(exposures=rows, has_more=True)
                if via is None:
                    via = origins(self.requirements, inventory)
                opened = dates[aid]
                deadline = opened + grace(adv["severity"])
                rows.append(dict(deployment_id=dep, advisory_id=aid, ecosystem=pkg[0], package=pkg[1],
                                 version=inventory[pkg], opened_day=opened, via=via[pkg],
                                 fix_by=deadline, exploited=adv["exploited_day"] is not None and adv["exploited_day"] <= day,
                                 overdue=day > deadline))
        return dict(exposures=rows, has_more=False)

    def _account(self, dep, aid, sign):
        """Remove the old contribution before a change, add the new one after."""
        adv = self.bulletins[aid]
        deadline = self.opened[dep][aid] + grace(adv["severity"])
        flagged = adv["exploited_day"] is not None
        weight = self.deployments[dep]["criticality"] * adv["severity"] * (10 if flagged else 1)
        count, exploited, risk = self.by_deadline.get(deadline, (0, 0, 0))
        if count + sign == 0:
            del self.by_deadline[deadline]
        else:
            self.by_deadline[deadline] = (count + sign, exploited + sign * flagged,
                                          risk + sign * weight)

    def summary(self, query=""):
        day = as_of(self, parse_qs(query, keep_blank_values=True))
        entry = self.history.lookup(self.history.totals, day)
        totals = entry[1] if entry else self.by_deadline
        # Apply the overdue multiplier at read time, including arbitrary day jumps.
        count = overdue = exploited = risk = 0
        for deadline, (size, flagged, weight) in totals.items():
            late = day > deadline
            count += size
            overdue += size if late else 0
            exploited += flagged
            risk += weight * (5 if late else 1)
        return dict(day=day, open_exposures=count, overdue=overdue,
                    exploited_open=exploited, risk=risk)

    def plans(self, _, body):
        day = body["day"]
        require(day not in self.planned, 409, "already_planned")
        upgrades = self.choose(day, body["slots"]) if body["slots"] else []
        self.planned.add(day)
        return 201, {"plan": dict(body, upgrades=upgrades)}

    def choose(self, day, slots):
        # Each bit denotes one advisory. Score the base cost once per
        # released version, then account for the deployment's overdue days.
        costs = {}
        deadlines = {}
        for aid, adv in self.bulletins.items():
            factor = 10000 if adv["exploited_day"] is not None else 1000 + adv["likelihood"]
            costs[aid] = adv["severity"] * factor
            deadlines[aid] = grace(adv["severity"])

        ranked = {}
        groups = defaultdict(list)
        for dep, packages in self.inventory.items():
            record = self.deployments[dep]
            if day % 7 not in record["windows"]:
                continue
            if any(start <= day <= end for start, end in self.frozen.get(dep, ())):
                continue
            horizon = min((w - day - 1) % 7 + 1 for w in record["windows"])
            for pkg, spelling in packages.items():
                current = version(pkg[0], spelling)
                ids = self.matches[pkg][current]
                if not ids:
                    continue
                if pkg not in ranked:
                    # For identical exposure sets only the newest can win.
                    newest = {}
                    for v in sorted(self.masks[pkg]):
                        if (pkg, v) in self.yanked:
                            continue
                        newest[self.masks[pkg][v]] = v
                    ranked[pkg] = sorted(
                        (sum(map(costs.get, self.matches[pkg][v])), v, mask)
                        for mask, v in newest.items())

                # A newly opened exposure cannot be overdue within seven days.
                # Only retained exposures can add to a target's base cost.
                penalties = []
                for aid in ids:
                    due = self.opened[dep][aid] + deadlines[aid]
                    late = min(horizon, day + horizon - 1 - due)
                    if late > 0:
                        penalties.append((self.bits[aid], 4 * late * costs[aid]))
                before = horizon * sum(map(costs.get, ids)) + sum(p for _, p in penalties)
                active = self.masks[pkg][current]
                best = None
                for base, number, mask in ranked[pkg]:
                    if best and base * horizon > -best[0]:
                        break
                    closed = active & ~mask
                    if not closed or number <= current:
                        continue
                    after = base * horizon + sum(p for bit, p in penalties if mask & bit)
                    candidate = (-after, closed.bit_count(), number)
                    if best is None or candidate > best:
                        best = candidate
                if best:
                    gain = (before + best[0]) * record["criticality"]
                    target = self.spellings[pkg][best[2]]
                    slot = (pkg, target, dep if pkg[0] == "plain" else None)
                    groups[slot].append((-gain, -best[1], dep, pkg, target))

        # Each deployment/package contributes to exactly one group. For
        # plain packages this preserves the original Stage 1 tie ordering.
        def priority(group):
            return sum(x[0] for x in group), sum(x[1] for x in group), min(group)[2:]

        ordered = sorted(groups.values(), key=priority)
        if not self.requirements:
            ordered = ordered[:slots]
        proposals = [dict(deployment_id=d, ecosystem=p[0], package=p[1], version=v)
                     for group in ordered for _, _, d, p, v in sorted(group)]
        return compatible_plan(self, proposals, slots) if self.requirements else proposals
