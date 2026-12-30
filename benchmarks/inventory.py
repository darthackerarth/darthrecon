"""Benchmark the local host-list aggregation path on both revisions."""

import argparse
import importlib.util
import platform
import tempfile
from datetime import date
from pathlib import Path
from statistics import median
from timeit import repeat
from unittest.mock import patch

from darthrecon.inventory import Inventory
from darthrecon.scope import Scope

HOSTS = [f"asset-{index % 500}.example.test" for index in range(5000)]


def checked(operation):
    def run():
        assert operation() == 500

    run()
    return median(repeat(run, number=10, repeat=7)) * 100


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-script", type=Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("darthrecon_baseline", args.baseline_script)
    if spec is None or spec.loader is None:
        parser.error("cannot load the baseline script")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    scope = Scope.parse({"exact": [], "subtrees": ["example.test"]})
    with tempfile.TemporaryDirectory(prefix="reforge-") as directory:
        root = Path(directory)
        path = root / "hosts.txt"
        path.write_text("\n".join(HOSTS), encoding="utf-8")

        def original():
            with tempfile.TemporaryDirectory(dir=root) as output:
                result = module.phase_subs(HOSTS, Path(output), False)
                return len(result.read_text(encoding="utf-8").splitlines())

        def current():
            inventory = Inventory(scope, date(2026, 7, 8))
            inventory.add_host_list(path)
            return len(inventory.document()["assets"])

        with patch.object(module, "have", return_value=False), patch.object(module, "log"):
            old_ms = checked(original)
        new_ms = checked(current)
        print(f"{platform.python_version()} {platform.system()} {platform.machine()}")
        print(
            f"5,000 rows / 500 hosts · 7 repeats of 10 · median old={old_ms:.2f} ms new={new_ms:.2f} ms"
        )


if __name__ == "__main__":
    main()
