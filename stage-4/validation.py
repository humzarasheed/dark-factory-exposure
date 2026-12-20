"""Strict input checks. No implicit numeric or string coercions."""
import re
from functools import lru_cache


class Failure(Exception):
    def __init__(self, status, code):
        self.reply = status, {"error": {"code": code, "message": code.replace("_", " ")}}


def require(condition, status=422, code="validation_failed"):
    if not condition:
        raise Failure(status, code)


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()))


def integer(value, low=0, high=None):
    require(type(value) is int and value >= low and (high is None or value <= high))


def string(value):
    require(type(value) is str and value)


def identifier(value):
    string(value)
    require(re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value))


def package(value):
    string(value)
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value))


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
LABELS = r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*"


def package_key(item):
    return item.get("ecosystem", "plain"), item["package"]


def package_fields(item, names):
    require(type(item) is dict)
    fields(item, names + (" ecosystem" if "ecosystem" in item else ""))
    eco, name = package_key(item)
    require(eco in ECOSYSTEMS)
    package(name)
    if "version" in item:
        string(item["version"])
        version(eco, item["version"])
    return eco


def crane_part(text):
    # Explicit end markers sort between a tilde and a letter, including
    # when one part has no more runs. Empty numeric runs compare as zero.
    ranks = {"~": -1, ".": 128, "+": 129}
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if letters or digits:
            require(len(digits) <= 9)
            runs.append((tuple(ranks.get(c, ord(c)) for c in letters) + (0,), int(digits or 0)))
    return tuple(runs) + (((0,), 0),)


@lru_cache(16384)
def version(eco, value):
    """Return an immutable ordering key, also used for release identity."""
    require(len(value) <= 64)
    if eco == "plain":
        require(re.fullmatch(TRIPLE, value))
        return tuple(map(int, value.split(".")))
    if eco == "wren":
        match = re.fullmatch(rf"({TRIPLE})(?:-({LABELS}))?(?:\+{LABELS})?", value)
        require(match)
        core, pre = match.groups()
        identifiers = []
        for label in pre.split(".") if pre else ():
            if label.isdigit():
                require(re.fullmatch(NUMBER, label))
                identifiers.append((1, int(label)))
            else:
                identifiers.append((0, label))
        return tuple(map(int, core.split("."))), pre is None, tuple(identifiers)
    if eco == "heron":
        match = re.fullmatch(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                             rf"(?:(a|b|rc|\.post|\.dev)({NUMBER}))?", value)
        require(match)
        epoch, release, suffix, serial = match.groups()
        parts = tuple(map(int, release.split(".")))
        rank = (".dev", "a", "b", "rc", None, ".post").index(suffix)
        return int(epoch or 0), parts + (0,) * (5 - len(parts)), rank, int(serial or 0)
    require(eco == "crane")
    match = re.fullmatch(rf"(?:({NUMBER}):)?([0-9][a-zA-Z0-9.+~]*)(?:-([a-zA-Z0-9.+~]+))?", value)
    require(match)
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")


def settings(obj):
    if "criticality" in obj:
        integer(obj["criticality"], 1, 5)
    if "windows" in obj:
        days = obj["windows"]
        require(type(days) is list and 1 <= len(days) <= 7)
        for day in days:
            integer(day, 0, 6)
        require(len(set(days)) == len(days))


def reset(body):
    fields(body, "teams deployments feed_token scanner_token ops_token")
    require(type(body["teams"]) is list and type(body["deployments"]) is list)
    tokens = [body[role + "_token"] for role in ("feed", "scanner", "ops")]
    teams = set()
    for team in body["teams"]:
        fields(team, "team_id token")
        identifier(team["team_id"])
        require(team["team_id"] not in teams)
        teams.add(team["team_id"])
        tokens.append(team["token"])
    for token in tokens:
        string(token)
    require(len(tokens) == len(set(tokens)))
    deployments = set()
    for dep in body["deployments"]:
        fields(dep, "deployment_id team_id criticality windows")
        identifier(dep["deployment_id"])
        identifier(dep["team_id"])
        require(dep["team_id"] in teams and dep["deployment_id"] not in deployments)
        deployments.add(dep["deployment_id"])
        settings(dep)


def validate_range(eco, interval):
    fields(interval, "introduced fixed")
    start, end = interval["introduced"], interval["fixed"]
    for bound in (start, end):
        if bound is not None:
            string(bound)
            version(eco, bound)
    if start and end:
        require(version(eco, start) < version(eco, end))


def validate(action, body, ecosystem=None):
    require(type(body) is dict and "day" in body)
    integer(body["day"])
    if action == "acceptances":
        fields(body, "day deployment_id advisory_id until")
        identifier(body["deployment_id"])
        identifier(body["advisory_id"])
        integer(body["until"], body["day"])
    elif action == "amendments":
        require(len(body) >= 2 and body.keys() <= {"day", "ranges", "severity"})
        if "severity" in body:
            integer(body["severity"], 0, 100)
        if "ranges" in body:
            ranges = body["ranges"]
            require(type(ranges) is list and 1 <= len(ranges) <= 10)
            for interval in ranges:
                validate_range(ecosystem, interval)
    elif action == "exploited" and "since" in body:
        fields(body, "day since")
        integer(body["since"], 0, body["day"])
    elif action == "tokens":
        if "role" in body:
            fields(body, "role token day")
            require(body["role"] in ("feed", "scanner"))
        else:
            fields(body, "team_id token day")
            identifier(body["team_id"])
        string(body["token"])
    elif action in ("releases", "yanks"):
        has_edges = action == "releases" and "requires" in body
        eco = package_fields(body, "package version day" + (" requires" if has_edges else ""))
        if has_edges:
            edges = body["requires"]
            require(type(edges) is list and len(edges) <= 10)
            seen = {body["package"]}
            for edge in edges:
                fields(edge, "package range")
                package(edge["package"])
                require(edge["package"] not in seen)
                seen.add(edge["package"])
                validate_range(eco, edge["range"])
    elif action == "freezes":
        fields(body, "deployment_id from until day")
        identifier(body["deployment_id"])
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif action == "advisories":
        eco = package_fields(body, "advisory_id package ranges severity likelihood day")
        identifier(body["advisory_id"])
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        require(type(ranges) is list and 1 <= len(ranges) <= 10)
        for interval in ranges:
            validate_range(eco, interval)
    elif action == "scans":
        fields(body, "day packages")
        require(type(body["packages"]) is list)
        seen = set()
        for item in body["packages"]:
            package_fields(item, "package version")
            require(package_key(item) not in seen)
            seen.add(package_key(item))
    elif action == "changes":
        require(2 <= len(body) and body.keys() <= {"criticality", "windows", "day"})
        settings(body)
    elif action == "plans":
        fields(body, "day slots")
        integer(body["slots"], 0, 1000)
    else:
        require(action in ("exploited", "withdrawal"))
        fields(body, "day")
