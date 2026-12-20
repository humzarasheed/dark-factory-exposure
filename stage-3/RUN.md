# Exposure Stage 3

From this directory, build and run with Docker.

```sh
docker build -t exposure-stage3-local . && docker run --name exposure-stage3 -p 127.0.0.1:8080:8080 -e PORT=8080 exposure-stage3-local
```

Check readiness with `curl http://127.0.0.1:8080/health`. Initialize callers and deployments with the Stage 1 reset body at `POST /_test/reset`. Keep the service on a trusted network. The unauthenticated test endpoints replace state and export sensitive history including tokens.

Use `docker start exposure-stage3` to restart the same container. Its writable layer retains /data/fleet.sqlite and the WAL. For storage across container replacement, add `-v exposure-stage3-data:/data` on first run. Run one service process per database.

Open [the operations dashboard](http://127.0.0.1:8080/dashboard) and enter the ops token. The page fetches fleet totals and up to 50 exposures directly from this service. Filtering changes the table only. Refresh retains the filter and token in the current page.

To migrate, save the Stage 2 response from `GET /_test/export` securely and post it unchanged as JSON to `POST /_test/import` on Stage 3. A successful import replaces all current data. Old retries retain their original shapes. Existing releases retain their ecosystem and have no requirements. The highest accepted day in a Stage 2 transfer is the earliest supported historical day.

Append `?as_of=7` to `/summary`, `/exposures` or a deployment URL to see the end of day 7. History records each changed deployment before its first edit of a day. Exposure snapshots group advisory ids by ecosystem and opening day. Summary snapshots preserve totals by deadline, so gaps between requests still reflect overdue transitions. The via list follows installed dependency edges even when the installed versions do not satisfy them.

## Checks

With Python 3.11 or newer, run `python3 -B -m unittest -v`. After building the image, run `python3 -B smoke.py` to test 50 concurrent HTTP writes, forced termination, restart, transfer and 50 simultaneous summary reads followed by alternating criticality changes and reads over 180,000 open exposures in a disposable container.

For the optional dashboard check, install Playwright in an isolated Python environment with `python3 -m pip install playwright` and `python3 -m playwright install chromium`. Run `python3 -B browser_check.py`. The check starts a temporary local server. The production image uses only the Python standard library.

## Behavior and limits

One lock serializes requests against an in-memory projection. SQLite commits each new validated mutation attempt, including business refusals, before the response. Authentication, path and validation failures precede key binding. The ordered journal reconstructs responses and exposure history on restart and import. Transfer validates a checksum and replays into fresh state before replacing the journal. The checksum detects corruption and does not authenticate the sender. Journal entries identify their originating stage for exact retry formatting. Journal size, transfer cost and startup time grow with request history.

The planner estimates risk through the next maintenance opportunity, including overdue days. It gives unflagged advisories a multiplier of 1 plus likelihood divided by 1000, using integer scaling. It compares net benefit across versions, including newly introduced exposures, then ranks the best option per deployment and package. The planner combines matching nonplain targets, ranks the resulting groups by summed benefit and skips frozen deployments and yanked targets. Selecting individual targets before grouping can miss beneficial combinations. Capacity can require a negative net benefit. This heuristic cannot predict future scans or publications and does not guarantee minimum quarterly loss.

For releases with dependencies the planner tries each proposed fix and backtracks through other targets and mandatory changes to incompatible neighbors. It checks incoming and outgoing edges against the simultaneous assignment. Each step fixes another installed package, so cycles terminate. Newly shared slots trigger another pass over deferred proposals. The search has exponential worst-case cost for densely conflicting constraints. It seeks feasible additions and does not globally optimize the number of support upgrades.
