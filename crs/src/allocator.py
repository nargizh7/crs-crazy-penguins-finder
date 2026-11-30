"""Efficiency-driven allocation of LLM money, worker concurrency and model tier.

A trial has exactly one hard external wall: the evaluator's LiteLLM key budget
(``CRS_COST_CEILING_USD`` mirrors it). Inside that wall nothing here is a fixed
share, reserve or time cap. Every decision follows from two measured quantities:

* pace: dollars left divided by the seconds the run is still expected to
  last (the deadline, or the scheduler's earlier stall-stop point), the spend
  rate that uses the budget up exactly when the run ends;
* yield: how often each (lane, tier) produced progress per dollar it spent.

A task receives its fair share of the money left for its time slice, scaled by
its lane's relative yield, and is handed to Claude Code as ``--max-budget-usd``
so no single session can take the trial's money (V6: one Sonnet task spent
$30.84 of $50 in 15 minutes). Workers are added only while measured burn per
worker stays under pace. Spend is the larger of the local LiteLLM-price
estimate (every attempt, including failed retries) and the key's own spend.
Claude Code's different price estimate is retained for diagnostics and for
translating a gateway-dollar allocation into its --max-budget-usd units. A
route with no configured token prices is calibrated against the key's spend
instead of being counted at Claude Code's prices (V7/V8: DeepSeek and GLM
counted that way read $50 while the key was at $6.4). Once the key is
exhausted model work stops and the Finder continues fuzzing-only.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
import time
import urllib.request
from collections import defaultdict
from dataclasses import dataclass

from crs.src.limits import env_bool, env_int

logger = logging.getLogger("crs.allocator")

# LiteLLM's key/team budget rejection ("Budget has been exceeded! Key=...") and
# its exception class. It arrives as HTTP 429 but is not a rate limit: it never
# clears during the trial, so it must stop model work instead of being retried.
BUDGET_EXHAUSTED = re.compile(r"budget has been exceeded|BudgetExceededError", re.I)

# A task needs roughly this many tool turns to read its target, build one input
# and run it through the harness. An allocation below that buys no evidence.
MIN_USEFUL_TURNS = env_int("CRS_MIN_USEFUL_TURNS", 10, 1, 200)
# Completed tasks needed before measured burn replaces the probe concurrency.
MEASURED_TASKS = 3
# Concurrency while burn is still unmeasured. Each session is already capped at
# its fair share, and the share shrinks as concurrency grows, so the money at
# risk before burn is measured does not depend on this count. A low count only
# delays the areas that wait (V9 libexif: two probe workers held the Fuji diff,
# which one 10-minute task then crashed, for the first 19 minutes).
PROBE_WORKERS = env_int("CRS_PROBE_WORKERS", 32, 1, 32)
# Claude Code dollars per gateway dollar are clamped to this range when they are
# calibrated from the key's spend; the measured routes sit between 1 and ~30.
PRICE_RATIO_RANGE = (1.0, 100.0)
# Unattributed key spend below this is too small (or too delayed) to calibrate on.
MIN_CALIBRATION_USD = 0.05
# Bounds for key_scale(); a lagging key reading keeps it near 1, never below.
KEY_SCALE_RANGE = (1.0, 10.0)
# Dollars kept below the key budget. LiteLLM lets in-flight requests finish past
# the wall (graded qualification: $50.69 and $50.20 on a $50 key); a session
# overshoots its cap by at most one turn, and the key reading lags about a minute.
DEFAULT_COST_MARGIN_USD = 3.0
# Yield-based shaping range; keeps one lucky task from starving other lanes.
WEIGHT_RANGE = (0.5, 2.0)


def budget_exhausted(text: str) -> bool:
    return bool(BUDGET_EXHAUSTED.search(text or ""))


def litellm_key_spend(base_url: str, api_key: str, timeout: float = 5.0) -> float | None:
    """Spend LiteLLM has metered against the calling key, or None if unknown."""
    if not base_url or not api_key:
        return None
    request = urllib.request.Request(
        base_url.rstrip("/") + "/key/info",
        headers={"Authorization": f"Bearer {api_key}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            data = json.loads(response.read().decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None
    info = data.get("info", data) if isinstance(data, dict) else {}
    try:
        spend = float(info.get("spend"))
    except (TypeError, ValueError):
        return None
    return spend if math.isfinite(spend) and spend >= 0 else None


def default_spend_probe():
    """Probe the proxy Claude Code already uses (set by configure_claude_env)."""
    if not env_bool("CRS_SPEND_PROBE", True):
        return None

    def probe() -> float | None:
        return litellm_key_spend(
            os.environ.get("ANTHROPIC_BASE_URL", ""),
            os.environ.get("ANTHROPIC_AUTH_TOKEN", ""),
        )

    return probe


@dataclass
class _Arm:
    tasks: int = 0
    progress: int = 0
    failures: int = 0
    spent: float = 0.0
    seconds: float = 0.0


class EfficiencyAllocator:
    def __init__(self, ledger, budget, *, spend_probe=None, clock=time.monotonic,
                 max_workers: int | None = None):
        self.ledger = ledger
        self.budget = budget
        ceiling = float(getattr(ledger, "ceiling", 0.0) or 0.0)
        margin = float(os.environ.get("CRS_COST_MARGIN_USD", DEFAULT_COST_MARGIN_USD) or 0)
        self.key_budget = ceiling - margin if ceiling > margin else ceiling
        # Each running session's allocation counts as spent until it finishes, so
        # every running session spending its whole cap still stays under the budget.
        self.reservations: dict[str, float] = {}
        self.spend_probe = spend_probe
        self.clock = clock
        self.probe_seconds = env_int("CRS_SPEND_PROBE_SECONDS", 60, 5, 3600)
        self._probe_at = float("-inf")
        self.external_spent: float | None = None
        self.exhausted = False
        self.exhausted_reason = ""
        self.arms: dict[tuple[str, str], _Arm] = defaultdict(_Arm)
        self._turn_cost: float | None = None
        self._lock = threading.RLock()
        # Hardware ceiling only: each worker runs builds, gdb and harness replays.
        cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else (os.cpu_count() or 4)
        self.max_workers = max_workers or env_int("CRS_MAX_WORKERS", max(1, min(12, cpus // 2)), 1, 32)
        self.last_capacity: dict = {}
        # The scheduler's re-planning slice: the length a fair share is priced over.
        self.slice_seconds = float(env_int("CRS_ROUND_SECONDS", 1800, 60, 7200))
        # The run's length, for the straight-line pace (reset after boot).
        self.total_seconds = float(budget.remaining(10**9)) if budget else 0.0
        # Seconds the run is still expected to last; the scheduler shortens it to
        # its stall-stop point so money is not rationed over hours never run.
        self.horizon = None
        # Per-model spend ceilings as a fraction of the key budget, so no single
        # provider in a mixed line-up can eat the trial. Parsed from
        # CRS_MODEL_BUDGET_CAPS="claude:0.35,glm:0.6" (substring:fraction). A model
        # whose name contains a listed substring may spend at most that fraction;
        # an uncapped model (e.g. the cheap one) is bounded only by the key budget.
        self.model_caps = self._parse_model_caps(os.environ.get("CRS_MODEL_BUDGET_CAPS", ""))

    @staticmethod
    def _parse_model_caps(raw: str) -> dict[str, float]:
        caps: dict[str, float] = {}
        for item in raw.split(","):
            item = item.strip()
            if not item or ":" not in item:
                continue
            key, _, value = item.rpartition(":")
            try:
                fraction = float(value)
            except ValueError:
                continue
            key = key.strip().lower()
            if key and 0.0 < fraction <= 1.0:
                caps[key] = fraction
        return caps

    # --- spend ---------------------------------------------------------------
    def refresh(self) -> None:
        """Poll the key's real spend on a cadence; exhaustion there is final."""
        if self.spend_probe is None or self.exhausted:
            return
        now = self.clock()
        if now - self._probe_at < self.probe_seconds:
            return
        self._probe_at = now
        try:
            spend = self.spend_probe()
        except Exception as exc:  # noqa: BLE001 - the probe is advisory
            logger.debug("spend probe failed: %s", exc)
            return
        if spend is None:
            return
        self.external_spent = spend
        if self.key_budget and spend >= self.key_budget:
            self.mark_exhausted(f"LiteLLM key spend ${spend:.2f} >= ${self.key_budget:.2f}")

    def _records(self) -> list:
        return list(getattr(self.ledger, "records", []) or [])

    @staticmethod
    def _priced(record) -> float:
        return float(record.get("estimated_litellm_cost") or 0.0)

    def unpriced_ratio(self) -> float:
        """Claude Code dollars per key dollar for routes with no configured prices.

        The key's spend minus the priced routes' estimates is what the unpriced
        routes really cost; their Claude Code totals divided by it is the price
        ratio. Without a usable key reading the ratio is 1, the old behaviour.
        """
        if self.external_spent is None:
            return 1.0
        records = self._records()
        priced = sum(self._priced(r) for r in records)
        reported = sum(float(r.get("reported_cost") or 0.0)
                       for r in records if self._priced(r) <= 0)
        actual = self.external_spent - priced
        if reported <= 0 or actual < MIN_CALIBRATION_USD:
            return 1.0
        low, high = PRICE_RATIO_RANGE
        return min(high, max(low, reported / actual))

    def key_scale(self) -> float:
        """Key spend per estimated dollar when every route is priced (>= 1).

        V9 libexif: the configured DeepSeek prices estimated $0.81 while the key
        billed $2.44, so per-session caps were about 3x looser than intended.
        """
        if self.external_spent is None:
            return 1.0
        records = self._records()
        if not records or any(self._priced(r) <= 0 for r in records if r.get("reported_cost")):
            return 1.0
        priced = sum(self._priced(r) for r in records)
        if priced < MIN_CALIBRATION_USD:
            return 1.0
        low, high = KEY_SCALE_RANGE
        return min(high, max(low, self.external_spent / priced))

    def _cost(self, record, ratio: float, scale: float = 1.0) -> float:
        priced = self._priced(record)
        return priced * scale if priced > 0 else float(record.get("reported_cost") or 0.0) / ratio

    @property
    def local_spent(self) -> float:
        ratio, scale = self.unpriced_ratio(), self.key_scale()
        return sum(self._cost(r, ratio, scale) for r in self._records())

    @property
    def spent(self) -> float:
        return max(self.local_spent, self.external_spent or 0.0)

    def money_left(self) -> float:
        if not self.key_budget:
            return float("inf")
        with self._lock:
            reserved = sum(self.reservations.values())
        return max(0.0, self.key_budget - self.spent - reserved)

    def reserve(self, task_id: str, amount: float | None) -> bool:
        """Hold a session's allocation until it finishes; False if it does not fit."""
        if amount is None or not self.key_budget:
            return True
        with self._lock:
            reserved = sum(self.reservations.values())
            if self.spent + reserved + amount > self.key_budget + 1e-9:
                return False
            self.reservations[task_id] = float(amount)
        return True

    def release(self, task_id: str) -> None:
        with self._lock:
            self.reservations.pop(task_id, None)

    def mark_exhausted(self, reason: str) -> None:
        with self._lock:
            if self.exhausted:
                return
            self.exhausted = True
            self.exhausted_reason = reason
        logger.warning("LLM budget exhausted (%s); continuing fuzzing-only", reason)

    def note_result_text(self, text: str) -> bool:
        if budget_exhausted(text):
            self.mark_exhausted("LiteLLM rejected a request: budget exceeded")
            return True
        return False

    # --- turn price ----------------------------------------------------------
    def observe_turns(self, cost: float, turns: int | None) -> None:
        """Exponentially smoothed dollars per model turn, from real sessions."""
        if not turns or turns <= 0 or cost <= 0:
            return
        sample = cost / turns
        with self._lock:
            self._turn_cost = sample if self._turn_cost is None else 0.7 * self._turn_cost + 0.3 * sample

    def min_useful_usd(self) -> float:
        return (self._turn_cost or 0.0) * MIN_USEFUL_TURNS

    def can_start(self) -> bool:
        """Start a task only when its fair share buys a useful attempt.

        A share below that is not raised to the floor (which overspent: a
        replay of V6's uncached prices ran out at 2.4 h). Waiting is enough,
        because the share grows as the time left shrinks.
        """
        self.refresh()
        if self.exhausted:
            return False
        left = self.money_left()
        if left <= 0:
            return False
        concurrency = max(1, int(self.last_capacity.get("capacity", 1) or 1))
        share = self.fair_share(self.slice_seconds, concurrency)
        if share < self.min_useful_usd():
            return False
        return not self.ahead_of_pace(share)

    def set_run_seconds(self, seconds: float) -> None:
        self.total_seconds = max(0.0, float(seconds))

    def seconds_left(self) -> float:
        """Seconds until the run is expected to end: the deadline or an earlier stop."""
        left = self.budget.remaining(10**9) if self.budget else 0.0
        if self.horizon is not None:
            try:
                left = min(left, max(0.0, float(self.horizon())))
            except Exception as exc:  # noqa: BLE001 - the horizon is advisory
                logger.debug("horizon failed: %s", exc)
        return left

    def ahead_of_pace(self, slack: float = 0.0) -> bool:
        """Spend is above the straight line from $0 at the start to the budget at the run's end.

        Capped tasks can end in a minute, so a per-task share alone does not
        bound the hourly rate; this line does. The end is the expected one, so
        a run that will stop early may spend at the matching faster rate.
        """
        if not self.key_budget or not self.total_seconds or not self.budget:
            return False
        elapsed = max(0.0, self.total_seconds - self.budget.remaining(10**9))
        expected = elapsed + self.seconds_left()
        used_fraction = min(1.0, elapsed / expected) if expected > 0 else 1.0
        allowed = self.key_budget * used_fraction + slack
        return self.spent > allowed

    # --- yield ---------------------------------------------------------------
    def observe(self, lane: str, tier: str, *, cost: float, seconds: float,
                progressed: bool, failed: bool) -> None:
        with self._lock:
            arm = self.arms[(lane, tier or "default")]
            arm.tasks += 1
            arm.spent += max(0.0, cost)
            arm.seconds += max(0.0, seconds)
            arm.progress += int(bool(progressed))
            arm.failures += int(bool(failed))

    def _prior_cost(self) -> float:
        # One "virtual" task: the cost of a useful attempt, or $0.50 before any
        # turn price is known. It keeps an unmeasured arm optimistic.
        return max(self.min_useful_usd(), 0.5)

    def _yield(self, arm: _Arm) -> float:
        return (arm.progress + 1.0) / (arm.spent + self._prior_cost())

    def relative_weight(self, lane: str, tier: str) -> float:
        with self._lock:
            # A deliberate, bounded escalation gets a full fair share until it has
            # its own measured yield, rather than the unmeasured-arm floor: it must
            # buy a real Claude session, not be starved into the cheap-model skip.
            if tier == "strong" and not self.arms.get((lane, "strong"), _Arm()).tasks:
                return 1.0
            measured = [arm for arm in self.arms.values() if arm.tasks]
            if not measured:
                return 1.0
            mean = sum(self._yield(arm) for arm in measured) / len(measured)
            own = self._yield(self.arms.get((lane, tier or "default"), _Arm()))
        low, high = WEIGHT_RANGE
        return min(high, max(low, own / mean if mean > 0 else 1.0))

    def prefers_cheap(self, lane: str) -> bool:
        """Cheap first, unless this lane's escalation tier measurably yields more per dollar."""
        with self._lock:
            cheap = self.arms.get((lane, "cheap"))
            strong = self.arms.get((lane, "escalation"))
            if not cheap or not strong or cheap.tasks < MEASURED_TASKS or strong.tasks < MEASURED_TASKS:
                return True
            return self._yield(cheap) >= self._yield(strong)

    def burn_per_worker_second(self) -> float | None:
        with self._lock:
            tasks = sum(arm.tasks for arm in self.arms.values())
            seconds = sum(arm.seconds for arm in self.arms.values())
            spent = sum(arm.spent for arm in self.arms.values())
        if tasks < MEASURED_TASKS or seconds <= 0:
            return None
        return spent / seconds

    # --- allocation ------------------------------------------------------------
    def pace(self) -> float:
        """Dollars per second that spends the remaining budget by the run's expected end."""
        left = self.money_left()
        seconds = self.seconds_left()
        if math.isinf(left):
            return float("inf")
        return left / max(seconds, 1.0)

    def capacity(self, *, open_areas: int) -> int:
        """Workers that fit under pace; at most one per open area, at most the hardware."""
        bound = max(1, min(self.max_workers, max(1, int(open_areas))))
        burn = self.burn_per_worker_second()
        pace = self.pace()
        if self.exhausted:
            value, reason = 1, "llm-budget-exhausted"
        elif burn is None:
            value, reason = min(bound, PROBE_WORKERS), "probe"
        elif burn <= 0 or math.isinf(pace):
            value, reason = bound, "unmetered"
        else:
            value = max(1, min(bound, int(pace / burn)))
            reason = "paced"
        self.last_capacity = {
            "capacity": value, "open_areas": int(open_areas), "reason": reason,
            "pace_usd_per_hour": None if math.isinf(pace) else round(pace * 3600, 4),
            "burn_usd_per_worker_hour": None if burn is None else round(burn * 3600, 4),
        }
        return value

    def fair_share(self, slice_seconds: float, concurrency: int) -> float:
        """Money left divided by the task slots left until the run's expected end."""
        left = self.money_left()
        if math.isinf(left):
            return left
        seconds = self.seconds_left() if self.budget else slice_seconds
        slots = max(1.0, max(1, concurrency) * seconds / max(60.0, float(slice_seconds)))
        return left / slots

    def spent_by_model(self, model: str) -> float:
        name = (model or "").lower()
        ratio, scale = self.unpriced_ratio(), self.key_scale()
        return sum(self._cost(r, ratio, scale) for r in self._records()
                   if name in str(r.get("model", "")).lower())

    def claude_price_ratio(self, model: str | None) -> float:
        """Observed Claude Code dollars per gateway-priced dollar for this route."""
        if not model:
            return 1.0
        matching = [r for r in self._records() if r.get("model") == model and self._priced(r) > 0]
        gateway = sum(self._priced(r) for r in matching)
        reported = sum(float(r.get("reported_cost") or 0.0) for r in matching)
        # A route without configured prices uses the ratio calibrated from the key.
        if gateway <= 0:
            return self.unpriced_ratio()
        # Claude Code dollars per real key dollar: divide out the estimate's shortfall.
        return max(1.0, reported / (gateway * self.key_scale()))

    def model_cap_remaining(self, model: str | None) -> float:
        """Dollars a model may still spend under its per-model ceiling (inf if uncapped)."""
        if not model or not self.model_caps or not self.key_budget:
            return float("inf")
        name = model.lower()
        remaining = float("inf")
        for key, fraction in self.model_caps.items():
            if key in name:
                spent = self.spent_by_model(key)
                remaining = min(remaining, max(0.0, self.key_budget * fraction - spent))
        return remaining

    def allocation(self, lane: str, tier: str, *, slice_seconds: float, concurrency: int,
                   model: str | None = None) -> float | None:
        """Dollars this task may spend, or None when spend is unmetered."""
        left = self.money_left()
        if math.isinf(left):
            return None
        if self.exhausted or left <= 0:
            return 0.0
        share = self.fair_share(slice_seconds, concurrency) * self.relative_weight(lane, tier)
        return min(left, share, self.model_cap_remaining(model))

    def session_cap(self, allocation: float, model: str | None = None) -> float:
        """Translate a gateway-dollar allocation to Claude Code's cap units.

        Claude Code checks the cap after each turn, so a session overshoots it by
        up to one turn (measured in the runner image: a $1.00 cap ended at $1.20).
        Reserve one measured gateway-priced turn, then use this model's observed
        price ratio. The LiteLLM key budget remains the hard spending wall.
        """
        turn = self._turn_cost or 0.0
        gateway_cap = allocation - turn if allocation > 2 * turn else allocation / 2
        return gateway_cap * self.claude_price_ratio(model)

    def snapshot(self) -> dict:
        with self._lock:
            arms = {
                f"{lane}|{tier}": {
                    "tasks": arm.tasks, "progress": arm.progress, "failures": arm.failures,
                    "spent": round(arm.spent, 6), "seconds": round(arm.seconds, 1),
                }
                for (lane, tier), arm in self.arms.items()
            }
        pace = self.pace()
        return {
            "key_budget": self.key_budget,
            "spent": round(self.spent, 6),
            "local_spent": round(self.local_spent, 6),
            "external_spent": self.external_spent,
            "unpriced_price_ratio": round(self.unpriced_ratio(), 4),
            "seconds_left": round(self.seconds_left(), 1),
            "money_left": None if math.isinf(self.money_left()) else round(self.money_left(), 6),
            "reserved": round(sum(self.reservations.values()), 6),
            "pace_usd_per_hour": None if math.isinf(pace) else round(pace * 3600, 4),
            "turn_cost": self._turn_cost,
            "exhausted": self.exhausted,
            "exhausted_reason": self.exhausted_reason,
            "arms": arms,
            "capacity": dict(self.last_capacity),
            "model_caps": dict(self.model_caps),
            "model_cap_spent": {key: round(self.spent_by_model(key), 6) for key in self.model_caps},
        }
