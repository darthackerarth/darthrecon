# Security

Report issues privately via [GitHub security advisories](https://github.com/darthackerarth/darthrecon/security/advisories/new).
Include the version, affected component and minimal synthetic evidence.
Remove real hostnames, credentials and customer information before sharing.

DarthRecon uses local evidence files and performs no network operations.
Restrict scope to authorized assets, use evidence from approved sources and
store input and report files in a private directory. Reports can contain
internal hostnames, IP addresses, source aliases and service metadata. Scope
is a host inventory boundary. Reports preserve external DNS destinations when
they occur in an in-scope record.

See [the workflow](.github/workflows/ci.yml) for dependency and test checks.
