"""Consolidate evidence and compare historical exposure snapshots."""

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from darthrecon.evidence import (
    KINDS,
    STATES,
    Observation,
    calendar_date,
    identifier,
    parse_observation,
)
from darthrecon.files import InputError, fields, items, load_json, one_of, read_text
from darthrecon.scope import Scope, hostname

MAX_SOURCES = 12
MAX_FILE = 4 * 1024 * 1024
MAX_RECORDS = 20_000
FINDINGS = {
    "tls-expired": ("high", "high", "Replace the expired certificate and verify deployment."),
    "tls-expiring": ("medium", "high", "Schedule certificate renewal before expiry."),
    "tls-untrusted": ("high", "high", "Review the chain and the collector's trust store."),
    "tls-name-mismatch": (
        "high",
        "high",
        "Use a certificate with the observed hostname in its SAN.",
    ),
    "tls-legacy-protocol": ("medium", "high", "Disable deprecated TLS versions."),
    "https-hsts": ("medium", "medium", "Review HSTS on the canonical HTTPS endpoint."),
    "html-csp": ("low", "medium", "Review an enforced Content Security Policy for this page."),
    "html-framing": ("low", "medium", "Set a frame-ancestors policy or X-Frame-Options."),
    "dns-non-global": ("info", "high", "Confirm whether publishing this address is intentional."),
}


@dataclass(frozen=True, slots=True)
class Source:
    name: str
    state: str
    captured_on: date

    def document(self) -> dict:
        return {"name": self.name, "state": self.state, "captured_on": self.captured_on.isoformat()}


class Inventory:
    def __init__(self, scope: Scope, as_of: date) -> None:
        self.scope = scope
        self.as_of = as_of
        self.sources: dict[str, Source] = {}
        self.assets: dict[str, dict[Observation, set[str]]] = defaultdict(lambda: defaultdict(set))
        self.excluded = 0
        self.records = 0

    def add_source(self, raw: object) -> None:
        data = fields(raw, {"schema_version", "source", "state", "captured_on", "records"})
        if type(data["schema_version"]) is not int or data["schema_version"] != 1:
            raise InputError("unsupported evidence schema version")
        source = Source(
            identifier(data["source"]),
            one_of(data["state"], STATES),
            calendar_date(data["captured_on"]),
        )
        records = items(data["records"], MAX_RECORDS)
        if source.state == "unavailable" and records:
            raise InputError("unavailable sources cannot contain observations")
        self.register(source, len(records))
        for index, raw_record in enumerate(records, start=1):
            try:
                record = fields(raw_record, {"host", "kind", "data"})
                host = hostname(record["host"])
                if self.scope.contains(host):
                    kind = one_of(record["kind"], KINDS)
                    observation = parse_observation(kind, record["data"], host)
                    self.assets[host][observation].add(source.name)
                else:
                    self.excluded += 1
            except InputError as exc:
                raise InputError(f"evidence record {index}: {exc}") from exc

    def register(self, source: Source, count: int) -> None:
        if source.name in self.sources:
            raise InputError("duplicate source name")
        if source.captured_on > self.as_of:
            raise InputError("evidence capture date follows the snapshot date")
        if len(self.sources) == MAX_SOURCES or self.records + count > MAX_RECORDS:
            raise InputError("too many sources or observations")
        self.records += count
        self.sources[source.name] = source

    def add_host_list(self, path: Path) -> None:
        lines = read_text(path, MAX_FILE).splitlines()
        hosts = [
            line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")
        ]
        source = Source("legacy-hosts", "partial", self.as_of)
        self.register(source, len(hosts))
        observation = Observation("inventory", "host", ())
        for value in hosts:
            host = hostname(value)
            if self.scope.contains(host):
                self.assets[host][observation].add(source.name)
            else:
                self.excluded += 1

    def document(self) -> dict:
        assets = []
        for host, observations in sorted(self.assets.items()):
            records = []
            findings: dict[tuple[str, str, str], set[str]] = defaultdict(set)
            for observation, sources in sorted(
                observations.items(), key=lambda item: (item[0].kind, item[0].key, item[0].facts)
            ):
                records.append(
                    {
                        "kind": observation.kind,
                        "key": observation.key,
                        "facts": list(observation.facts),
                        "sources": sorted(sources),
                    }
                )
                for code in finding_codes(observation, self.as_of):
                    findings[code, observation.kind, observation.key].update(sources)
            details = []
            for (code, kind, key), sources in sorted(findings.items()):
                relevance, confidence, recommendation = FINDINGS[code]
                details.append(
                    {
                        "code": code,
                        "kind": kind,
                        "key": key,
                        "relevance": relevance,
                        "confidence": confidence,
                        "recommendation": recommendation,
                        "sources": sorted(sources),
                    }
                )
            assets.append({"host": host, "observations": records, "findings": details})
        return {
            "schema_version": 1,
            "type": "exposure-snapshot",
            "as_of": self.as_of.isoformat(),
            "scope": self.scope.document(),
            "sources": [self.sources[name].document() for name in sorted(self.sources)],
            "excluded_records": self.excluded,
            "assets": assets,
        }


def finding_codes(observation: Observation, as_of: date) -> list[str]:
    codes: list[str] = []
    if (
        observation.kind == "dns"
        and observation.facts[-1] == "non-global"
        and observation.key in {"A", "AAAA"}
    ):
        codes.append("dns-non-global")
    elif observation.kind == "tls":
        protocol, expiry, name, trust, *_ = observation.facts
        days = (date.fromisoformat(expiry) - as_of).days
        if days < 0:
            codes.append("tls-expired")
        elif days <= 30:
            codes.append("tls-expiring")
        if name == "mismatch":
            codes.append("tls-name-mismatch")
        if trust == "untrusted":
            codes.append("tls-untrusted")
        if protocol in {"TLS1.0", "TLS1.1"}:
            codes.append("tls-legacy-protocol")
    elif observation.kind == "http":
        status, mime, hsts, csp, framing, *_ = observation.facts
        if 200 <= int(status) < 300:
            if observation.key.startswith("https:") and hsts != "enabled":
                codes.append("https-hsts")
            if mime == "html":
                if csp == "absent":
                    codes.append("html-csp")
                if framing == "absent":
                    codes.append("html-framing")
    return codes


def read_snapshot(path: Path) -> dict:
    doc = fields(
        load_json(path, 48 * 1024 * 1024),
        {"schema_version", "type", "as_of", "scope", "sources", "excluded_records", "assets"},
    )
    if (
        type(doc["schema_version"]) is not int
        or doc["schema_version"] != 1
        or doc["type"] != "exposure-snapshot"
    ):
        raise InputError("unsupported snapshot format")
    return doc


def snapshot_index(doc: dict, scope: Scope) -> dict[str, set[tuple[str, str, tuple[str, ...]]]]:
    assets = {}
    total = 0
    for raw_asset in items(doc["assets"], MAX_RECORDS):
        asset = fields(raw_asset, {"host", "observations", "findings"})
        host = hostname(asset["host"])
        if host in assets or not scope.contains(host):
            raise InputError("snapshot contains duplicate or out-of-scope assets")
        observations = set()
        for raw in items(asset["observations"], MAX_RECORDS):
            total += 1
            if total > MAX_RECORDS:
                raise InputError("snapshot exceeds the observation limit")
            record = fields(raw, {"kind", "key", "facts", "sources"})
            kind = one_of(record["kind"], KINDS)
            key = record["key"]
            if not isinstance(key, str) or re.fullmatch(r"[a-zA-Z0-9:-]{1,24}", key) is None:
                raise InputError("invalid snapshot observation key")
            facts = items(record["facts"], 20)
            if any(not isinstance(value, str) or len(value) > 254 for value in facts):
                raise InputError("invalid snapshot observation")
            observations.add((kind, key, tuple(facts)))
        if not observations:
            raise InputError("snapshot asset has no observations")
        assets[host] = observations
    return assets


def snapshot_sources(doc: dict) -> dict[str, str]:
    sources = {}
    for raw in items(doc["sources"], MAX_SOURCES):
        data = fields(raw, {"name", "state", "captured_on"})
        name = identifier(data["name"])
        if name in sources or calendar_date(data["captured_on"]) > calendar_date(doc["as_of"]):
            raise InputError("invalid snapshot source metadata")
        sources[name] = one_of(data["state"], STATES)
    if not sources:
        raise InputError("snapshot must name its sources")
    return sources


def compare(previous: dict, current: dict) -> dict:
    scope = Scope.parse(previous["scope"])
    if scope != Scope.parse(current["scope"]):
        raise InputError("snapshots must use the same normalized scope")
    if calendar_date(previous["as_of"]) > calendar_date(current["as_of"]):
        raise InputError("snapshots must be supplied in chronological order")
    before = snapshot_index(previous, scope)
    after = snapshot_index(current, scope)
    prior_sources = snapshot_sources(previous)
    latest_sources = snapshot_sources(current)
    complete = prior_sources == latest_sources and set(prior_sources.values()) == {"complete"}
    changes = []
    for host in sorted(before.keys() & after.keys()):
        for change, records in (
            ("observed", after[host] - before[host]),
            ("missing" if complete else "unverified", before[host] - after[host]),
        ):
            counts = defaultdict(int)
            for kind, key, _ in records:
                counts[kind, key] += 1
            changes.extend(
                {"host": host, "kind": kind, "key": key, "change": change, "count": count}
                for (kind, key), count in sorted(counts.items())
            )
    return {
        "schema_version": 1,
        "type": "exposure-diff",
        "coverage_comparable": complete,
        "observation_changes": changes,
        "previous": previous["as_of"],
        "current": current["as_of"],
        "added_assets": sorted(after.keys() - before.keys()),
        "removed_assets": sorted(before.keys() - after.keys()) if complete else [],
        "unverified_absences": sorted(before.keys() - after.keys()) if not complete else [],
        "new_observations": sorted(
            host for host in before.keys() & after.keys() if after[host] - before[host]
        ),
        "missing_observations": sorted(
            host for host in before.keys() & after.keys() if before[host] - after[host]
        )
        if complete
        else [],
        "unverified_observation_absences": sorted(
            host for host in before.keys() & after.keys() if before[host] - after[host]
        )
        if not complete
        else [],
    }
