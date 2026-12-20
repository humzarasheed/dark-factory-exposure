# Exposure Stage 2

From this directory, build and run with Docker.

```sh
docker build -t exposure-stage2-local . && docker run --name exposure-stage2 -p 127.0.0.1:8080:8080 -e PORT=8080 exposure-stage2-local
```

Check readiness with `curl http://127.0.0.1:8080/health`. Initialize callers and deployments with the Stage 1 reset body at `POST /_test/reset`. Keep the service on a trusted network. The unauthenticated test endpoints replace state and export sensitive history including tokens.

Use `docker start exposure-stage2` to restart the same container. Its writable layer retains /data/fleet.sqlite and the WAL. For storage across container replacement, add `-v exposure-stage2-data:/data` on first run. Run one service process per database.

Open [the operations dashboard](http://127.0.0.1:8080/dashboard) and enter the ops token. The page fetches fleet totals and up to 50 exposures directly from this service. Filtering changes the table only. Refresh retains the filter and token in the current page.

To migrate, save the Stage 1 response from `GET /_test/export` securely and post it unchanged as JSON to `POST /_test/import` on Stage 2. A successful import replaces all current data. Old retries retain their original shapes. New reads identify legacy packages as plain.

## Checks

With Python 3.11 or newer, run `python3 -B -m unittest -v`. After building the image, run `python3 -B smoke.py` to test 50 concurrent HTTP writes, forced termination, restart, transfer and 50 simultaneous summary reads followed by alternating criticality changes and reads over 180,000 open exposures in a disposable container.

For the optional dashboard check, install Playwright in an isolated Python environment with `python3 -m pip install playwright` and `python3 -m playwright install chromium`. Run `python3 -B browser_check.py`. The check starts a temporary local server. The production image uses only the Python standard library.

## Behavior and limits

One lock serializes requests against an in-memory projection. SQLite commits each new validated mutation attempt, including business refusals, before the response. Authentication, path and validation failures precede key binding. The ordered journal reconstructs responses and exposure history on restart and import. Transfer validates a checksum and replays into fresh state before replacing the journal. The checksum detects corruption and does not authenticate the sender. The journal distinguishes original Stage 1 requests from Stage 2 requests. Journal size, transfer cost and startup time grow with request history.

The planner estimates risk through the next maintenance opportunity, including overdue days. It gives unflagged advisories a multiplier of 1 plus likelihood divided by 1000, using integer scaling. It compares net benefit across versions, including newly introduced exposures, then ranks the best option per deployment and package. The planner combines matching nonplain targets, ranks the resulting groups by summed benefit and skips frozen deployments and yanked targets. Selecting individual targets before grouping can miss beneficial combinations. Capacity can require a negative net benefit. This heuristic cannot predict future scans or publications and does not guarantee minimum quarterly loss.
