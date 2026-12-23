# Contributing

## Setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python codeghost.py doctor
```

## Tests

```bash
python -m pytest tests -q
```

Tests that need the network (downloading a model) fail without it; nothing else does. Do not delete, weaken or skip a test
to get a green run. A false positive or crash found on a real repository gets a regression test in
`tests/test_real_world_regressions.py` that names the repository and commit.

## Benchmark data

- Never commit a dataset, a dataset excerpt or a split list.
- Tune and debug only on development splits. Never look at, tune on or train on held-out cases.
- A held-out set is scored once, with the analyzer frozen and the mapping committed first. Record the commit.
- Keep the old numbers when a mapping changes; a new mapping is a new version.
- Synthetic results are reported as synthetic.

See [docs/benchmarks.md](docs/benchmarks.md).

## Changes to rules

A new or changed rule needs a positive and a negative test. Check it does not move the false-negative suite
(`scripts/run_fn_benchmark.py --set main`) or the development benchmarks, and say what it does to them in the commit
message. Findings must carry a rule id, severity, category, location and message; data-flow findings also carry the source
and the path.

## Commits and pull requests

Work on a branch and open a pull request against `main`. Describe what changed, how it was tested and what was measured.
