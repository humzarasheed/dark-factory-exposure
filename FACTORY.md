# How I ran the Exposure factory

I operated the Band Desktop room for ShipIt's Exposure project. I sent one assignment covering all four stages. The Coordinator controlled when each specification became available to the other seats. Each stage had to stand on its own so a reviewer could build an earlier version after the next one shipped.

## Recreating the room

Start with a clean event checkout, an empty Git repository at `../band-work/result` and a separate `../band-work/checks` directory for reports. Install the event harness dependencies and start Docker. Create one room, assign the linked mandates and replace the handles in your copies with your own seat handles.

| Seat | Harness | Model | Effort | Provider |
| --- | --- | --- | --- | --- |
| [Coordinator](mandates/coordinator.md) | Codex | `gpt-6.3-astra` | medium | OpenAI |
| [Implementer](mandates/implementer.md) | Codex | `gpt-6.3-astra` | medium | OpenAI |
| [Reviewer](mandates/reviewer.md) | Codex | `gpt-6.3-astra` | medium | OpenAI |

I sent the Coordinator one assignment covering all four stages, including the paths, permitted inputs and verification steps. That original dispatch is the only human text message in [room.json](room.json).

1. The Coordinator opens the current specification and shares it with both seats. For each later stage, the Coordinator directs the Implementer to copy the last accepted service into a new folder.
2. The Implementer writes the code and tests, then hands over a commit and reproduction steps. The Reviewer designs separate checks and tests that exact commit.
3. The Reviewer sends failures directly to the Implementer. Each fix gets a new commit and a fresh review. The Coordinator freezes the approved revision before opening the next specification, or reports a blocker and stops.

Three seats kept scope, implementation and approval separate. That cost extra handoffs, but nobody approved their own work. The seats planned in parallel and took turns on the CPU so competing tests wouldn’t distort latency measurements. I chose medium effort across all three Codex seats to keep review cycles short. I didn’t benchmark other effort levels.

## Two rejections that mattered

**Task #6 · A valid token opened the fleet too soon.** All 12 supplied Stage 2 checks passed on `b845a2ba`. What bothered me was how ordinary the missed action was. In a fresh Chromium session, the Reviewer entered a valid token and clicked **Refresh** before **Open fleet**. The page showed 255 summary and exposure elements when it should have shown none. In `8d6392c6`, Refresh stays disabled until the fleet opens successfully, and editing the token clears access.

**Task #12 · Correct answers still missed the deadline.** The Reviewer requested 50 historical summaries for different dates at once. On `c03b90a5`, every answer was correct, but 19 took longer than one second. The slowest took 1,531 ms. The Implementer reused scan checkpoints while keeping late reports out of earlier views. On `e0b49420`, the Reviewer repeated the same workload. All 50 finished on time, the slowest in 136 ms.

## Time and cost

All times are Pakistan time (UTC+05:00) on December 20, 2026 unless noted.

- The guide counts the first through last seat message, including pauses. The first seat text was at 16:30:00 and the final report at 17:59:31. The 90 min 52 s from my 16:28:39 dispatch includes time before the first seat spoke.
- The Implementer hit a usage limit at 16:59:12. I stopped the seat at 17:19:33 and resumed it at 17:19:38. I gave no new instructions and did not restart the assignment.
- The December 21 startup events came after acceptance and added no seat text to the run.

Band Desktop displayed an **estimated model cost of $24.46**. Across three sessions, [usage.json](usage.json) records 482,265 input tokens, 40,234,561 cache-read tokens, zero cache-write tokens and 108,849 output tokens.

## What the service achieved

All four stages passed the supplied isolated checks in a fresh local clone. The final service passed all 32 cumulative checks.

| Stage | Starting loss | Service loss | Local score / 100 |
| --- | ---: | ---: | ---: |
| 1 | 80,301,721 | 43,146,239 | 46.3 |
| 2 | 57,393,453 | 28,054,453 | 51.1 |
| 3 | 234,418,135 | 74,875,186 | 68.1 |
| 4 | 251,271,324 | 99,862,239 | 60.3 |

All eight simulator audits passed. I used `held.quarter_score(loss, start_loss)` for each pair. These estimates cover one public seed and a local implementation of the starting policy.
