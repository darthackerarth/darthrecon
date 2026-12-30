# DarthRecon

> The Force is strong with those who recon properly.

DarthRecon consolidates authorized, locally supplied exposure evidence into an
asset inventory. Import DNS, HTTP and TLS observations from your approved
collectors, retain provenance, review configuration findings and compare
snapshots across assessments. Evaluation runs offline with the Python standard
library.

## Install

Use Python 3.12 or later. From a clone, create a virtual environment and install
the package.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install .
```

On Windows PowerShell, activate with `./.venv/Scripts/Activate.ps1`. After
installation, `python -m darthrecon` and `darthrecon` provide the same CLI.

## Run the synthetic lab

The checked-in example uses reserved DNS names and a documentation address.
Its observations represent a fixture. Run the commands from the checkout.

```sh
darthrecon snapshot --scope examples/scope.json --source examples/observations.json --as-of 2026-07-08
darthrecon snapshot --scope examples/scope.json --source examples/observations.json --as-of 2026-07-08 --format json -o snapshot.json
darthrecon snapshot --scope examples/scope.json --source examples/observations.json --as-of 2026-07-08 --format html -o report.html
darthrecon compare snapshot.json snapshot.json --format json
```

The example shows three in-scope assets, one excluded record and an upcoming
certificate expiry. Open the HTML report in a local browser. To compare
assessments, retain the JSON snapshots and use the earlier file as the first
argument. The result distinguishes newly observed evidence from unverified
absences when coverage changed.

## Reference

| Command | Purpose |
| --- | --- |
| `darthrecon --version` | Show the installed version |
| `darthrecon snapshot --scope FILE --source FILE` | Review evidence. Repeat `--source` for additional independent sources |
| `darthrecon snapshot --scope FILE --hosts FILE` | Import a legacy host list as partial evidence. Blank lines and comments beginning with `#` are accepted |
| `darthrecon compare PREVIOUS CURRENT` | Compare JSON snapshots with the same normalized scope |

The snapshot command accepts `--as-of YYYY-MM-DD` and `--format text|json|csv|html`.
The date defaults to the current UTC day. Compare accepts `--format text|json`.
Both commands accept `-o/--output FILE`, `--dry-run`, and a choice of
`-v/--verbose`, `--debug` or `-q/--quiet`. Dry runs validate inputs and
coverage without writing a report. Quiet mode suppresses the default text on
stdout and preserves requested structured output. Use `--help` on each
command for flag usage.

| Exit | Meaning |
| --- | --- |
| 0 | Completed with complete or comparable evidence |
| 2 | Invalid input, arguments or file access error |
| 3 | Report or dry run completed with partial, unavailable or incomparable coverage |
| 130 | Interrupted |

See the [evidence format and architecture](docs/architecture.md),
[troubleshooting guide](docs/troubleshooting.md), [maintenance guide](CONTRIBUTING.md),
[roadmap](docs/roadmap.md) and [Reforge audit](docs/reforge.md).

## License and author

MIT. See [LICENSE](LICENSE). Created by [darthackerarth](https://github.com/darthackerarth).
