# Contributing

Open an issue for major schema or CLI changes. Preserve reproducibility with
synthetic data and flag changes to report contracts in the changelog. Prefer
specific regression tests for incorrect findings, source coverage and scope
boundaries. See [architecture](docs/architecture.md) for module responsibilities.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install --no-deps -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation -e .
python -m pip check
python -m ruff check .
python -m ruff format --check .
python -m coverage run -m pytest
python -m coverage report
pip-audit --local --strict --progress-spinner off
```

Use Python 3.12 or newer. Windows contributors can activate the same
environment using `./.venv/Scripts/Activate.ps1` in PowerShell. The test
matrix covers Linux 3.12 and 3.13, macOS 3.12 and Windows 3.12 in CI.

For a release proposal, update the semantic version and changelog together.
After approval, tag the reviewed commit with a matching `vX.Y.Z` tag. The
workflow gates distribution artifacts on lint, coverage, dependency audit,
build, wheel reproducibility and an installed CLI smoke test. Artifacts are
uploaded to the workflow run. Publication is a separate maintainer action.
