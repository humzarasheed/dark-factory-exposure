# Exposure Stage 4

From this directory, build and run with Docker.

```sh
docker build -t exposure-stage4-local . && docker run --name exposure-stage4 -p 127.0.0.1:8080:8080 -e PORT=8080 exposure-stage4-local
```

Check readiness with `curl http://127.0.0.1:8080/health`. Initialize callers and deployments with the Stage 1 reset body at `POST /_test/reset`. Keep the service on a trusted network. The unauthenticated test endpoints replace state and export sensitive history including tokens.

Use `docker start exposure-stage4` to restart the same container. Its writable layer retains /data/fleet.sqlite and the WAL. For storage across container replacement, add `-v exposure-stage4-data:/data` on first run. Run one service process per database.

Open [the operations dashboard](http://127.0.0.1:8080/dashboard) and enter the ops token. The page fetches fleet totals and up to 50 exposures directly from this service. Filtering changes the table only. Refresh retains the filter and token in the current page.

To migrate, save the Stage 3 response from `GET /_test/export` securely and post it unchanged as JSON to `POST /_test/import` on Stage 4. A successful import replaces all current data. Old retries retain their original status and body. Scans and explicit knowledge cutoffs cannot predate the highest accepted day of that transfer. Earlier Stage 3 history remains readable within its original bounds.

Append `?as_of=7` to `/summary`, `/exposures` or a deployment URL for the end of day 7 using the latest information. On the first two endpoints, `?as_of=7&known=10` gives the view at the end of day 10 of what held on day 7. The service orders events by effective day and acceptance sequence. It records when scans and exploit flags became known. A late scan can change continuity and opening dates without changing the newest installed version.

Risk uses severity on the requested day. Acceptance suppresses risk and overdue status through its inclusive end, including after reopening. Accepted exposures remain visible and counted. Plans exclude them as reasons to upgrade. A plan never updates inventory, so missed upgrades remain eligible until a scan changes the installed software.

## Checks

With Python 3.11 or newer, run `python3 -B -m unittest -v`. After building the image, run `python3 -B smoke.py` to test 50 concurrent HTTP writes, forced termination, restart, transfer and 50 simultaneous summary reads followed by alternating criticality changes and reads over 180,000 open exposures in a disposable container.

For the optional dashboard check, install Playwright in an isolated Python environment with `python3 -m pip install playwright` and `python3 -m playwright install chromium`. Run `python3 -B browser_check.py`. The check starts a temporary local server. The production image uses only the Python standard library.

## Behavior and limits

One lock serializes requests against an in-memory projection. SQLite commits each new validated mutation attempt, including business refusals, before the response. Authentication, path and validation failures precede key binding. The ordered journal reconstructs responses and exposure history on restart and import. Transfer validates a checksum and replays into fresh state before replacing the journal. The checksum detects corruption and does not authenticate the sender. Journal entries identify their originating stage for exact retry formatting. Historical reads after corrections reconstruct affected timelines and cache summary results. Journal size, transfer cost and startup time grow with request history.

The planner estimates risk through the next maintenance opportunity, including overdue days. It gives unflagged advisories a multiplier of 1 plus likelihood divided by 1000, using integer scaling. It compares net benefit across versions, including newly introduced exposures, then ranks the best option per deployment and package. The planner combines matching nonplain targets, ranks the resulting groups by summed benefit and skips frozen deployments and yanked targets. Selecting individual targets before grouping can miss beneficial combinations. Capacity can require a negative net benefit. This heuristic cannot predict future scans or publications and does not guarantee minimum quarterly loss.

For releases with dependencies the planner tries each proposed fix and backtracks through other targets and mandatory changes to incompatible neighbors. It checks incoming and outgoing edges against the simultaneous assignment. Each step fixes another installed package, so cycles terminate. Newly shared slots trigger another pass over deferred proposals. The search has exponential worst-case cost for densely conflicting constraints. It seeks feasible additions and does not globally optimize the number of support upgrades.
