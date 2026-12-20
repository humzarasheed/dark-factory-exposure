"""Exercise a disposable, resource-limited container over HTTP."""
import http.client
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from test_service import SEED


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True).strip()


def call(path, body=None, key="x"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    headers = {"Authorization": "Bearer f", "Idempotency-Key": key}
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


if __name__ == "__main__":
    cid = docker("run", "-d", "--cpus=2", "--memory=3g", "-p", "127.0.0.1::8015",
                 "-e", "PORT=8015", "exposure-stage1-local")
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
    finally:
        docker("rm", "-f", cid)
