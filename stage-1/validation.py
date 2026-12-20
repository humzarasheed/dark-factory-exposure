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


@lru_cache(8192)
def version(value):
    part = r"(?:0|[1-9][0-9]{0,8})"
    require(re.fullmatch(rf"{part}\.{part}\.{part}", value))
    return tuple(map(int, value.split(".")))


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


def validate(action, body):
    require(type(body) is dict and "day" in body)
    integer(body["day"])
    if action == "tokens":
        if "role" in body:
            fields(body, "role token day")
            require(body["role"] in ("feed", "scanner"))
        else:
            fields(body, "team_id token day")
            identifier(body["team_id"])
        string(body["token"])
    elif action == "releases":
        fields(body, "package version day")
        package(body["package"])
        string(body["version"])
        version(body["version"])
    elif action == "advisories":
        fields(body, "advisory_id package ranges severity likelihood day")
        identifier(body["advisory_id"])
        package(body["package"])
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        require(type(ranges) is list and 1 <= len(ranges) <= 10)
        for interval in ranges:
            fields(interval, "introduced fixed")
            start, end = interval["introduced"], interval["fixed"]
            for bound in (start, end):
                if bound is not None:
                    string(bound)
                    version(bound)
            if start and end:
                require(version(start) < version(end))
    elif action == "scans":
        fields(body, "day packages")
        require(type(body["packages"]) is list)
        seen = set()
        for item in body["packages"]:
            fields(item, "package version")
            package(item["package"])
            string(item["version"])
            version(item["version"])
            require(item["package"] not in seen)
            seen.add(item["package"])
    elif action == "changes":
        require(2 <= len(body) and body.keys() <= {"criticality", "windows", "day"})
        settings(body)
    elif action == "plans":
        fields(body, "day slots")
        integer(body["slots"], 0, 1000)
    else:
        require(action == "exploited")
        fields(body, "day")
