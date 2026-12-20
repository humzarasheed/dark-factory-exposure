"""Current fleet projection. Only scans replace inventory."""
import re
from collections import defaultdict
from urllib.parse import parse_qs

from validation import identifier, require, version


def affected(advisory, v):
    return any((r["introduced"] is None or version(r["introduced"]) <= v)
               and (r["fixed"] is None or v < version(r["fixed"]))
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
        self.bulletins = {}
        # Index each released version by the advisory ids it falls under.
        self.matches = defaultdict(dict)
        self.bits = {}
        self.masks = defaultdict(dict)
        self.planned = set()
        self.retries = {}

    def check_path(self, caller, action, target):
        if action in ("deployment", "changes", "scans", "exposures") and target is not None:
            dep = self.deployments.get(target)
            require(dep and (caller[0] != "team" or dep["team_id"] == caller[1]), 404, "not_found")
        if action in ("advisory", "exploited"):
            require(target in self.bulletins, 404, "not_found")

    def apply(self, action, target, body):
        day = body["day"]
        require(day >= self.day, 409, "stale_time")
        reply = getattr(self, action)(target, body)
        self.day = day
        return reply

    def releases(self, _, body):
        pkg, v = body["package"], body["version"]
        require(v not in self.matches[pkg], 409, "already_released")
        self.matches[pkg][v] = {a for a, adv in self.bulletins.items()
                                if adv["package"] == pkg and affected(adv, version(v))}
        self.masks[pkg][v] = sum(self.bits[a] for a in self.matches[pkg][v])
        return 201, {"release": body}

    def advisories(self, _, body):
        aid, pkg = body["advisory_id"], body["package"]
        require(aid not in self.bulletins, 409, "already_exists")
        adv = dict(body, published_day=body["day"], exploited_day=None)
        del adv["day"]
        self.bits[aid] = 1 << len(self.bits)
        self.bulletins[aid] = adv
        for v, ids in self.matches[pkg].items():
            if affected(adv, version(v)):
                ids.add(aid)
                self.masks[pkg][v] |= self.bits[aid]
        for dep, packages in self.inventory.items():
            if pkg in packages and aid in self.matches[pkg][packages[pkg]]:
                self.opened[dep][aid] = body["day"]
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
        packages = {i["package"]: i["version"] for i in body["packages"]}
        previous = self.opened[dep]
        current = {}
        for pkg, v in packages.items():
            require(v in self.matches.get(pkg, {}), 409, "unknown_release")
            for aid in self.matches[pkg][v]:
                current[aid] = previous.get(aid, body["day"])
        for aid in previous.keys() - current.keys():
            self._account(dep, aid, -1)
        self.inventory[dep] = packages
        self.opened[dep] = current
        for aid in current.keys() - previous.keys():
            self._account(dep, aid, 1)
        record = self.deployments[dep]
        record.update(last_scan_day=body["day"],
                      packages=sorted(body["packages"], key=lambda i: i["package"]))
        return 200, {"deployment": record}

    def changes(self, dep, body):
        record = self.deployments[dep]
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
        limit = params.get("limit", ["100"])[0]
        require(re.fullmatch("[0-9]+", limit) and 1 <= int(limit) <= 500)
        cursor = ("", "")
        if "after" in params:
            cursor = tuple(params["after"][0].split("/"))
            require(len(cursor) == 2)
            for part in cursor:
                identifier(part)
        rows = []
        for dep in sorted(self.opened):
            if selected and selected != dep or dep < cursor[0]:
                continue
            if caller[0] == "team" and self.deployments[dep]["team_id"] != caller[1]:
                continue
            for aid in sorted(self.opened[dep]):
                if (dep, aid) <= cursor:
                    continue
                if len(rows) == int(limit):
                    return dict(exposures=rows, has_more=True)
                adv = self.bulletins[aid]
                pkg = adv["package"]
                opened = self.opened[dep][aid]
                deadline = opened + grace(adv["severity"])
                rows.append(dict(deployment_id=dep, advisory_id=aid, package=pkg,
                                 version=self.inventory[dep][pkg], opened_day=opened,
                                 fix_by=deadline, exploited=adv["exploited_day"] is not None,
                                 overdue=self.day > deadline))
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

    def summary(self):
        # Apply the overdue multiplier at read time, including arbitrary day jumps.
        count = overdue = exploited = risk = 0
        for deadline, (size, flagged, weight) in self.by_deadline.items():
            late = self.day > deadline
            count += size
            overdue += size if late else 0
            exploited += flagged
            risk += weight * (5 if late else 1)
        return dict(day=self.day, open_exposures=count, overdue=overdue,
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
        choices = []
        for dep, packages in self.inventory.items():
            record = self.deployments[dep]
            if day % 7 not in record["windows"]:
                continue
            horizon = min((w - day - 1) % 7 + 1 for w in record["windows"])
            for pkg, current in packages.items():
                ids = self.matches[pkg][current]
                if not ids:
                    continue
                if pkg not in ranked:
                    # For identical exposure sets only the newest can win.
                    newest = {}
                    for v in sorted(self.masks[pkg], key=version):
                        newest[self.masks[pkg][v]] = v
                    ranked[pkg] = sorted(
                        (sum(map(costs.get, self.matches[pkg][v])), version(v), mask, v)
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
                for base, number, mask, v in ranked[pkg]:
                    if best and base * horizon > -best[0]:
                        break
                    closed = active & ~mask
                    if not closed or number <= version(current):
                        continue
                    after = base * horizon + sum(p for bit, p in penalties if mask & bit)
                    candidate = (-after, closed.bit_count(), number, v)
                    if best is None or candidate > best:
                        best = candidate
                if best:
                    gain = (before + best[0]) * record["criticality"]
                    choices.append((-gain, -best[1], dep, pkg, best[3]))
        return [dict(deployment_id=d, package=p, version=v)
                for _, _, d, p, v in sorted(choices)[:slots]]
