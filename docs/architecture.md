# Architecture and evidence format

```mermaid
flowchart LR
  Scope[Scope file] --> Validate[Validate and normalize]
  Evidence[Local JSON sources and host list] --> Validate
  Validate --> Filter[Scope matching by DNS label]
  Filter --> Project[DNS, TLS and HTTP projections]
  Project --> Inventory[Merge by hostname and observation]
  Inventory --> Rules[Finding rules and provenance]
  Rules --> Export[Text, JSON, CSV or HTML]
  Export --> Snapshots[JSON snapshots]
  Snapshots --> Changes[Coverage-aware comparison]
```

| Module | Responsibility |
| --- | --- |
| `cli.py` | Commands, logging, stage progress, exit codes |
| `files.py` | Bounded UTF-8 input, strict JSON and atomic report writes |
| `scope.py` | DNS canonicalization and allowlist matching |
| `evidence.py` | Type-specific validation and reduction of raw evidence |
| `inventory.py` | Deduplication, provenance, findings and snapshot comparison |
| `report.py` | Human and machine report projections |

## Scope

The scope file contains the arrays `exact` and `subtrees`. An exact name
authorizes that host. A subtree authorizes its apex and any descendant matched
on DNS label boundaries. Both arrays may appear together and at least one
entry is required. ASCII names and already encoded IDNA labels are accepted.
Case and a single terminal dot are normalized. Scope applies to the observed
host. DNS record targets may refer to external services, which remain record
values and never become observed assets.

## Evidence version 1

Each JSON file contains `schema_version: 1`, `source`, `state`,
`captured_on` and `records`. Choose a stable source alias made of letters,
digits, dots, hyphens and underscores. Use `complete` only for comparable
coverage of the source's export set. Use `partial` for an incomplete export
and `unavailable` when a source produced no observations. Maintain the same
source aliases and coverage definitions across assessments. Dates use
`YYYY-MM-DD` in UTC.

Each record has `host`, `kind`, and `data`.

| Kind | Data fields |
| --- | --- |
| `inventory` | Empty object |
| `dns` | `record_type` and string `value`. Supports A, AAAA, CNAME, MX, NS and TXT. MX uses the usual two-part priority and hostname. TXT is reduced to presence |
| `tls` | `port`, `protocol` (`TLS1.0` through `TLS1.3` or `unknown`), `expires_on`, `dns_names` (SAN DNS names), `trust` (`verified`, `untrusted`, `unknown`) and optional `fingerprint_sha256` (64 hex characters) |
| `http` | `scheme`, `port`, final `status` and a map of header strings. Export values from a single observed response. Supply one normalized value per header name |

A snapshot accepts up to 12 sources and 20,000 observations total, with up to
4 MiB per source. JSON reads reject duplicate keys and non-finite numbers.
Scope exclusions are counted without reporting their hostnames. Operator
supplied input paths are independent of the evidence. Use a trusted local output
directory.

## Interpretation

TLS rules use the collector's certificate metadata and recorded trust
decision. The expiry classification is based on the snapshot day and
wildcard SAN matching covers one DNS label. Expiry within 30 days is a renewal
signal. Browser-header findings apply to captured successful responses and
CSP/framing checks are limited to HTML. HSTS on HTTPS requires a positive,
unambiguous `max-age`. CSP and framing checks indicate the presence of
recognized directives or options. Known product tokens from `Server` or
`X-Powered-By` provide technology hints. Raw headers, TXT values and
unmatched certificate DNS names are excluded from reports.

The severity and confidence of a finding reflect its rule and evidence
quality. Review source dates, vantage point and conflicting observations.
Comparisons operate on canonical observations and exclude source dates from
the signal. Asset and observation losses are qualified by coverage. When both
snapshots contain the same set of complete sources, a removal means the
observation is absent in the newer export. Retain the backing evidence for
operational review.
