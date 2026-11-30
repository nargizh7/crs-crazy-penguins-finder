# Finder Test Suite Structure

355 tests total (as of 2026-10-31).

## Directory layout

```
tests/
├── conftest.py                     # Root-level sys.path setup
├── test_*.py                       # 248 existing tests (unchanged)
│
├── stress/                         # 17 tests — real log failure scenarios
│   └── test_log_failure_scenarios.py
│       ├── SQLite3: priority inflation (32 areas, 10+ CPVs)
│       ├── pcre2: toolchain contamination (22/39 areas)
│       ├── Shadowsocks: 4/5 CPV stall + should_stop timing
│       └── Combined: 64 areas, rapid submissions, all-deprioritized
│
├── regression/                     # 15 tests — specific bug fixes
│   ├── test_priority_inflation.py  # Submission boost capping, discrimination
│   └── test_toolchain_contamination.py  # Three-tier filter, area closing
│
├── integration/                    # 8 tests — multi-component lifecycle
│   └── test_full_lifecycle.py
│       ├── SQLite3 full scenario
│       ├── Recon → scheduling pipeline
│       ├── Replay → engagement → submission lifecycle
│       └── Reach record open → active → exploited
│
└── unit/                           # 37 tests — isolated component behavior
    ├── test_toolchain_detection.py # Parametrized detection (all 3 tiers)
    ├── test_schema_round_trip.py   # Schema validation + persist/reload
    └── test_scheduler_signals.py   # Engagement, should_stop, deferred retry
```

## Running tests

```bash
# All tests
python -m pytest tests/ -v

# Only stress tests
python -m pytest tests/stress/ -v

# Only regression tests
python -m pytest tests/regression/ -v

# Only a specific failure scenario
python -m pytest tests/stress/test_log_failure_scenarios.py -k "shadowsocks" -v
```

## Log sources

Stress tests are derived from actual benchmark runs:

| Source | Location | Key failure |
|--------|----------|-------------|
| SQLite3 full | `submissions/crsbench-qualification-v2/` | Priority inflation |
| pcre2 full | Prior session analysis | 22/39 toolchain areas |
| Shadowsocks full | `crazy_penguins/logs/campaign-afc-shadowsocks-full-01-*` | 4/5 CPV stall |
| Mongoose delta | `crazy_penguins/logs/campaign-afc-mongoose-delta-01-*` | Success baseline |
