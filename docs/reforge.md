# Operation Reforge audit

## Original version

Audited revision `334932269f3216516c995908156c78c647c51521`. The original
checkout contained a single pipeline script, README and MIT license. Its
CLI help ran on Python 3.12.14. The checkout contained zero tests, so there
was no baseline coverage percentage. The legacy executable was reviewed
statically and its local host aggregation phase was benchmarked with
external collectors disabled.

| Area | Investigation |
| --- | --- |
| Architecture | The CLI and ten pipeline stages combined shell execution, collection, analysis, logging and output. Some documented files and workflows were absent |
| Reliability | Child exit status was ignored in the output-to-file helper. Empty DNS output fell back to the unresolved host list, then produced a resolved-host count. The resume flag was parsed without a general resume mechanism |
| Scope and security | Operator input and file paths entered shell command strings. Subsequent stages lacked a central allowlist check for collected URLs. Raw output preserved URL values and active phases could run even when a user wanted an inventory |
| Dependency and portability | Installation instructions used many external tools at unpinned versions, and phases also relied on Unix utilities. No inventory of installed versions or CI checks existed |
| Result quality | Suppressed subprocess failures resembled successful empty results. URL-pattern categories and fallback copies were weak evidence of actual application behavior. The JavaScript fallback matched parts of file URLs |
| Performance and experience | Aggregation made repeated full passes over files and invoked a shell pipeline for applicable transformations. Output favored terminal counts and offered limited integration with earlier assessments |

## Changes and trade-offs

Version 2 moves inventory into a typed Python package with a bounded evidence
boundary. The scope matcher operates on normalized DNS labels. DNS, TLS and
HTTP project observations into typed categories before merging; reports
retain contributing sources. Unavailable and partial inputs have explicit CI
semantics, and comparison qualifies observations absent from a newer snapshot.
The legacy host list remains usable as a single partial source.

The original shell runner, filename resume logic, scanning stages and
IDOR/SQLi candidate artifacts were removed. These paths mixed collection,
vulnerability probing and reporting. V2 is an offline analysis stage for
collector artifacts, so network discovery, rate limits, request retry and
connection reuse belong to the approved upstream collector. The package has
zero runtime dependencies. Input limits, atomic writes, restricted report
fields and HTML escaping keep the report path predictable. TLS trust is
supplied by the evidence collector.

The new layout is `src/darthrecon/` (package), `examples/` (synthetic
evidence), `tests/` (regressions and large input exercise), `benchmarks/`
(controlled comparisons), `docs/` and `.github/workflows/`. Install with
`python -m pip install .` and see the [CLI reference](../README.md).

## Controlled benchmark

| Python 3.12.14, Linux x86_64 | Original | V2 |
| --- | ---: | ---: |
| Median host aggregation, 5,000 rows and 500 unique hosts | 50.40 ms | 11.43 ms |

Each measurement is the median of seven batches of ten calls. The original
used its shell-backed aggregation phase and returned a sorted text artifact.
V2 reads the same synthetic rows from a file and builds an in-memory,
scope-checked snapshot. Both checks verify the same final unique host count.
This measures a local workflow, including distinct file operations. It
supports no throughput claim about collecting over the network. The load
regression exercises deduplication at the same cardinality without timing
thresholds.

```sh
git show 3349322:darthrecon.py > /tmp/darthrecon-original.py
PYTHONPATH=src python benchmarks/inventory.py --baseline-script /tmp/darthrecon-original.py
```

## Related tools and differentiation

- Subfinder specializes in passive subdomain discovery. Save sanitized names
  from an approved collection run and consolidate them alongside HTTP/TLS and
  DNS evidence in the inventory. [Subfinder](https://github.com/projectdiscovery/subfinder)
- ProjectDiscovery httpx focuses on HTTP observation and technology probes.
  The useful integration boundary is a sanitized export with an explicit
  source state and observation timestamp. [httpx](https://github.com/projectdiscovery/httpx)
- OWASP Amass is geared toward external asset discovery and network mapping.
  DarthRecon targets smaller, portable assessment artifacts that can be
  tracked over time without operating a mapping stack. [OWASP Amass](https://github.com/owasp-amass/amass)

## Verification and limitations

49 tests passed with 95% combined statement and branch coverage in the local Linux run. Ruff and the pinned development dependency audit passed.

The Linux suite checks deduplication, scope enforcement, DNS families, TLS
configuration, HTTP header signals, sensitive field omission, structured
reports, strict JSON, incomplete evidence and CLI behavior. CI enforces 85%
coverage and checks the full pinned development environment for known
advisories. The local distribution check builds and compares the wheel from
the source distribution with a wheel built from the checkout.

Historical conclusions remain conditional on collection completeness,
comparable source identities and input integrity. Technology clues are limited
to recognized header tokens. TLS chain evaluation happens in the collector.
The analysis uses date-level certificate expiry and a defined subset of DNS
types and HTTP configuration rules. See the [roadmap](roadmap.md).
