# Exposure

**Dark Factory Hackathon 2026 · Exposure track · ShipIt**

When a team has more vulnerable packages than patch slots, which upgrades should it make today? Exposure matches advisories to deployed versions, tracks overdue fixes and recommends upgrades that fit the team's maintenance windows and dependency constraints.

I’m [Hamza Rasheed](https://starfieldlabs.ai/u/hamzarasheed). I ran a three-agent factory in BAND Desktop. [FACTORY.md](FACTORY.md) explains how they built and reviewed the service, including two defects the supplied checks missed.

## What shipped

Each folder contains a complete service. Each new stage carries the previous accepted version forward and leaves the earlier folder intact.

| Stage | What changed | Accepted commit |
| --- | --- | --- |
| [1](stage-1/RUN.md) | Inventory, advisory matching, risk and patch plans | `8266beb6` |
| [2](stage-2/RUN.md) | Package ecosystems, migration and the operations dashboard | `8d6392c6` |
| [3](stage-3/RUN.md) | Dependency-aware plans and historical queries | `0ab4b68c` |
| [4](stage-4/RUN.md) | Late scans, corrected history, advisory revisions and risk acceptance | `e0b49420` |


## Try Stage 4

From this repository’s root, start a disposable container. Keep it on loopback because the test endpoints can reset state.

```sh
docker build -t exposure-stage4-local ./stage-4
docker run --rm -p 127.0.0.1:8080:8080 -e PORT=8080 exposure-stage4-local
```

Once [health](http://127.0.0.1:8080/health) responds, open a second terminal at the **event checkout root** with its Python environment active. This resets the local fleet, plays a simulated quarter and checks the result.

```sh
cd challenges/exposure/test
python - <<'PY'
import world_4 as world

quarter = world.make_quarter(7)
client = world.Http("http://127.0.0.1:8080")
try:
    fleet = world.World(quarter, client, 4)
    result = fleet.play()
    world.audit(fleet)
    print("Quarter loss", result.loss)
    print("Local demo ops token", quarter["reset"]["ops_token"])
finally:
    client.close()
PY
```

### Open the fleet dashboard

1. When the simulator finishes, find `Local demo ops token` in the second terminal. **Copy only the value after the label.**
2. Open the [Stage 4 dashboard](http://127.0.0.1:8080/dashboard).
3. Paste the value into **Ops token** and click **Open fleet**.

You should see fleet totals and the first 50 active exposures. Use **Ecosystem** to narrow the table. Scans, advisories and patch plans go through the API. Click **Refresh** after a change.

## Verify the submission

From the event checkout root, using the participant guide’s directory layout, run the following commands.

```sh
python -m harness check ../band-work/result --track exposure
python -m harness run --track exposure --repo ../band-work/result --all --mode isolated
```
