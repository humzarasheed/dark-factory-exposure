"""Exercise a disposable, resource-limited container over HTTP."""
import http.client
import json
import subprocess
import time
import threading
from concurrent.futures import ThreadPoolExecutor

from test_service import SEED


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def call(path, body=None, key="x", token="f", timeout=1):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": key}
    try:
        conn.request("GET" if body is None else "POST", path,
                     json.dumps(body) if body is not None else None, headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def ready():
    global port
    port = int(docker("port", cid, "8015/tcp").split(":")[-1])
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if call("/health")[0] == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.1)
    raise TimeoutError("No healthy response")


def write(i):
    return call("/releases", dict(package="p", version=f"1.0.{i}", day=1), str(i))


def summary_load():
    deployments = [dict(SEED["deployments"][0], deployment_id=str(i)) for i in range(300)]
    assert call("/_test/reset", dict(SEED, deployments=deployments))[0] == 204
    assert write(0)[0] == 201
    for dep in deployments:
        name = dep["deployment_id"]
        body = dict(day=1, packages=[dict(package="p", version="1.0.0")])
        assert call(f"/deployments/{name}/scans", body, name, "s")[0] == 200
    for i in range(600):
        adv = dict(advisory_id=str(i), day=1, package="p", severity=90, likelihood=0,
                   ranges=[dict(introduced=None, fixed=None)])
        assert call("/advisories", adv, f"adv{i}")[0] == 201

    barrier = threading.Barrier(50, timeout=10)

    def read(_):
        barrier.wait()
        start = time.perf_counter()
        status, data = call("/summary", token="o", timeout=10)
        elapsed = time.perf_counter() - start
        assert status == 200 and json.loads(data) == dict(
            day=1, open_exposures=180000, overdue=0, exploited_open=0, risk=48600000)
        return elapsed

    with ThreadPoolExecutor(50) as pool:
        times = sorted(pool.map(read, range(50)))
    print(f"50 summaries, max {times[-1]:.3f}s, over 1s {sum(t > 1 for t in times)}")
    assert times[-1] <= 1

    def filtered(_):
        barrier.wait()
        status, body = call("/exposures?ecosystem=wren", token="o")
        assert status == 200 and json.loads(body) == {"exposures": [], "has_more": False}

    with ThreadPoolExecutor(50) as pool:
        list(pool.map(filtered, range(50)))
    print("50 concurrent empty ecosystem pages passed")

    def mixed(i):
        start = time.perf_counter()
        if i % 2:
            status, data = call("/summary", token="o", timeout=10)
            risk = json.loads(data)["risk"]
            assert 0 <= risk - 48600000 <= 25 * 54000
            assert (risk - 48600000) % 54000 == 0
        else:
            status, _ = call(f"/deployments/{i // 2}/changes",
                             dict(day=1, criticality=4), str(i), "o", timeout=10)
        assert status == 200
        return time.perf_counter() - start

    with ThreadPoolExecutor(50) as pool:
        jobs = []
        for i in range(50):
            jobs.append(pool.submit(mixed, i))
            time.sleep(.004)
        times = [job.result() for job in jobs]
    assert json.loads(call("/summary", token="o")[1])["risk"] == 48600000 + 25 * 54000
    print(f"Mixed traffic, max {max(times):.3f}s, over 1s {sum(t > 1 for t in times)}")
    assert max(times) <= 1

    assert call("/advisories/0/exploited", dict(day=60, since=2), "flag")[0] == 200

    def historical(day):
        barrier.wait()
        start = time.perf_counter()
        status, data = call(f"/summary?as_of={day}", token="o", timeout=10)
        elapsed = time.perf_counter() - start
        factor = 5 if day > 8 else 1
        # 25 deployments at criticality 4 and 275 at 3. One flag since day 2.
        expected = 925 * 90 * (609 if day >= 2 else 600) * factor
        assert status == 200 and json.loads(data)["risk"] == expected
        return elapsed

    with ThreadPoolExecutor(50) as pool:
        times = list(pool.map(historical, range(1, 51)))
    print(f"50 historical summaries, max {max(times):.3f}s")
    assert max(times) <= 1


def inventory_history_load():
    deployments = [dict(SEED["deployments"][0], deployment_id=str(i)) for i in range(300)]
    assert call("/_test/reset", dict(SEED, deployments=deployments))[0] == 204
    packages = [dict(package=f"p{i}", version="1.0.0") for i in range(30)]
    for i, item in enumerate(packages):
        assert call("/releases", dict(item, day=0), str(i))[0] == 201
    for i in range(2, 6):
        assert call("/releases", dict(day=0, package="p0", version=f"{i}.0.0"), f"v{i}")[0] == 201
    adv = dict(advisory_id="a", day=0, package="p0", severity=90, likelihood=0,
               ranges=[dict(introduced=None, fixed=None)])
    assert call("/advisories", adv, "adv")[0] == 201
    for day in range(5):
        packages[0]["version"] = f"{day+1}.0.0"
        for dep in deployments:
            name = dep["deployment_id"]
            assert call(f"/deployments/{name}/scans", dict(day=day, packages=packages),
                        f"{day}-{name}", "s")[0] == 200
    assert call("/advisories/a/exploited", dict(day=60, since=0), "flag")[0] == 200
    barrier = threading.Barrier(50, timeout=10)

    def historical(day):
        barrier.wait()
        start = time.perf_counter()
        status, data = call(f"/summary?as_of={day}", token="o", timeout=10)
        elapsed = time.perf_counter() - start
        assert status == 200 and json.loads(data) == dict(
            day=day, risk=4050000, overdue=300, open_exposures=300, exploited_open=300)
        return elapsed

    with ThreadPoolExecutor(50) as pool:
        times = list(pool.map(historical, range(10, 60)))
    print(f"Changing inventory, max {max(times):.3f}s, over 1s {sum(t > 1 for t in times)}")
    assert max(times) <= 1


if __name__ == "__main__":
    cid = docker("run", "-d", "--cpus=2", "--memory=3g", "-p", "127.0.0.1::8015",
                 "-e", "PORT=8015", "exposure-stage4-local")
    try:
        ready()
        assert call("/_test/reset", SEED)[0] == 204
        start = time.perf_counter()
        with ThreadPoolExecutor(50) as pool:
            results = list(pool.map(write, range(50)))
        assert all(x[0] == 201 for x in results)
        print("50 writes in %.3fs" % (time.perf_counter() - start))
        snapshot = call("/_test/export")
        docker("kill", cid)
        docker("start", cid)
        ready()
        assert call("/_test/export") == snapshot and write(0) == results[0]
        assert call("/_test/reset", SEED)[0] == 204
        assert call("/_test/import", json.loads(snapshot[1]))[0] == 204
        assert write(49) == results[49]
        print("Crash recovery and transfer passed")
        summary_load()
        inventory_history_load()
    finally:
        docker("rm", "-f", cid)
