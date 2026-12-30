import csv
import json
from datetime import date
from pathlib import Path

import pytest

from darthrecon.cli import main
from darthrecon.evidence import (
    calendar_date,
    dns_observation,
    http_observation,
    matches_name,
    tls_observation,
)
from darthrecon.files import InputError, load_json, read_text, write_report
from darthrecon.inventory import Inventory, compare, read_snapshot
from darthrecon.report import render
from darthrecon.scope import Scope, hostname

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SCOPE = {"exact": ["archive.example.test"], "subtrees": ["fleet.example.test"]}


def source(records=None, **overrides):
    return {
        "schema_version": 1,
        "source": "collector",
        "state": "complete",
        "captured_on": "2026-07-01",
        "records": records or [],
        **overrides,
    }


def record(kind="inventory", host="fleet.example.test", **facts):
    return {"kind": kind, "host": host, "data": facts}


def inventory():
    return Inventory(Scope.parse(SCOPE), date(2026, 7, 8))


def snap(records, **overrides):
    collection = inventory()
    collection.add_source(source(records, **overrides))
    return collection.document()


@pytest.mark.parametrize(
    "value",
    [
        "http://example.test",
        "a..test",
        "a.test..",
        "127.0.0.1",
        "ä.example.test",
        "-a.test",
        "a.test:443",
        "a.test\n",
        "a",
    ],
)
def test_invalid_hostname(value):
    with pytest.raises(InputError):
        hostname(value)


def test_scope_normalizes_and_enforces_label_boundaries():
    scope = Scope.parse({"exact": ["Archive.Example.TEST."], "subtrees": ["Fleet.Example.test"]})
    assert scope.document() == SCOPE
    assert scope.contains("archive.example.test")
    assert not scope.contains("new.archive.example.test")
    assert scope.contains("a.b.fleet.example.test")
    assert scope.contains("fleet.example.test")
    assert not scope.contains("notfleet.example.test")
    assert not scope.contains("fleet.example.test.other.test")
    with pytest.raises(InputError):
        Scope.parse({"exact": [], "subtrees": []})


@pytest.mark.parametrize(
    ("kind", "value", "facts"),
    [
        ("AAAA", "2606:4700:0000::1111", ("2606:4700::1111", "global")),
        ("MX", "00010 Mail.Example.Test.", ("10", "mail.example.test")),
        ("MX", "0 .", ("0", ".")),
        ("NS", "NS.example.test", ("ns.example.test",)),
        ("TXT", "private=discarded", ("present",)),
    ],
)
def test_dns_projections(kind, value, facts):
    assert dns_observation({"record_type": kind, "value": value}).facts == facts


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("MX", "5"),
        ("MX", "99999 mail.example.test"),
        ("MX", "1 ."),
        ("AAAA", "127.0.0.1"),
        ("AAAA", "fe80::1%eth0"),
        ("A", "bad"),
        ("CNAME", 1),
    ],
)
def test_invalid_dns(kind, value):
    with pytest.raises(InputError):
        dns_observation({"record_type": kind, "value": value})


def test_correlates_deduplicated_observations_and_omits_raw_secrets():
    collection = inventory()
    host = "Portal.Fleet.EXAMPLE.test."
    http = record(
        "http",
        host,
        scheme="https",
        port=443,
        status=200,
        headers={
            "Content-Type": "text/html",
            "Server": "nginx/1.2",
            "Set-Cookie": "operator-secret",
        },
    )
    collection.add_source(source([http, http, record(host="outside.example.test")]))
    collection.add_source(source([http], source="second"))
    result = collection.document()
    assert result["excluded_records"] == 1
    (asset,) = result["assets"]
    assert asset["host"] == "portal.fleet.example.test"
    (observation,) = asset["observations"]
    assert observation["sources"] == ["collector", "second"]
    assert observation["facts"][-1] == "nginx"
    assert {f["code"] for f in asset["findings"]} == {"https-hsts", "html-csp", "html-framing"}
    for format_name in ("text", "json", "csv", "html"):
        assert "operator-secret" not in render(result, format_name)
    assert len(list(csv.DictReader(render(result, "csv").splitlines()))) == 4


def test_tls_wildcards_findings_and_fingerprint():
    host = "one.fleet.example.test"
    assert matches_name("*.fleet.example.test", host)
    assert not matches_name("*.fleet.example.test", "deep.one.fleet.example.test")
    assert matches_name(host.upper(), host)
    tls = {
        "port": 443,
        "expires_on": "2026-07-07",
        "dns_names": ["other.example.test"],
        "protocol": "TLS1.0",
        "trust": "untrusted",
        "fingerprint_sha256": "A" * 64,
    }
    result = snap([record("tls", host, **tls)])
    (asset,) = result["assets"]
    assert asset["observations"][0]["facts"][-1] == "a" * 64
    assert {f["code"] for f in asset["findings"]} == {
        "tls-expired",
        "tls-untrusted",
        "tls-name-mismatch",
        "tls-legacy-protocol",
    }
    with pytest.raises(InputError):
        tls_observation(dict(tls, fingerprint_sha256="invalid"), host)
    assert tls_observation(dict(tls, dns_names=[]), host).facts[2] == "unknown"


def test_http_applies_browser_rules_only_to_successful_html():
    good = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "frame-ancestors 'none'",
        "Content-Type": "text/html",
    }
    http = record("http", scheme="https", port=443, status=200, headers=good)
    redirect = record("http", scheme="https", port=8443, status=302, headers={})
    api = record(
        "http", scheme="https", port=443, status=200, headers={"Content-Type": "application/json"}
    )
    assert snap([http, redirect])["assets"][0]["findings"] == []
    assert [f["code"] for f in snap([api])["assets"][0]["findings"]] == ["https-hsts"]


@pytest.mark.parametrize(
    "change",
    [
        {"headers": {"Server": "a", "server": "b"}},
        {"headers": {"X": "a\nb"}},
        {"headers": []},
        {"port": True},
        {"status": 101},
        {"scheme": "file"},
    ],
)
def test_malformed_http_evidence_fails(change):
    with pytest.raises(InputError):
        http_observation({"scheme": "https", "port": 443, "status": 200, "headers": {}} | change)


def test_changing_coverage_does_not_claim_removal():
    common = "portal.fleet.example.test"
    before = snap(
        [
            record(host="archive.example.test"),
            record("dns", common, record_type="A", value="192.0.2.10"),
        ]
    )
    new_records = [
        record("dns", common, record_type="A", value="192.0.2.12"),
        record(host="api.fleet.example.test"),
    ]
    after = snap(new_records)
    delta = compare(before, after)
    assert delta["added_assets"] == ["api.fleet.example.test"]
    assert delta["removed_assets"] == ["archive.example.test"]
    assert delta["new_observations"] == delta["missing_observations"] == [common]
    assert [row["change"] for row in delta["observation_changes"]] == ["observed", "missing"]
    partial = compare(before, snap(new_records, state="partial"))
    assert partial["removed_assets"] == []
    assert partial["unverified_absences"] == ["archive.example.test"]
    assert partial["unverified_observation_absences"] == [common]
    assert "Unverified absences" in render(partial, "text")
    with pytest.raises(InputError):
        compare(before, dict(after, scope={"exact": ["outside.test"], "subtrees": []}))
    with pytest.raises(InputError):
        compare(before, dict(after, as_of="2026-07-07"))
    assert compare(before, before)["observation_changes"] == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema_version": True},
        {"state": "unknown"},
        {"state": "unavailable"},
        {"captured_on": "2027-01-01"},
        {"source": "\x1b"},
        {"records": [record("unknown")]},
    ],
)
def test_source_validation(overrides):
    with pytest.raises(InputError):
        inventory().add_source(source([record()]) | overrides)


def test_duplicate_source_and_collection_limits():
    collection = inventory()
    collection.add_source(source())
    with pytest.raises(InputError):
        collection.add_source(source())
    with pytest.raises(InputError):
        inventory().add_source(source([record()] * 20_001))
    with pytest.raises(InputError):
        calendar_date("2026-02-30")


@pytest.mark.parametrize(
    "text", ['{"x":1,"x":2}', '{"x":NaN}', '{"x":1e999}', "[broken", "[" * 2000]
)
def test_strict_json(tmp_path, text):
    path = tmp_path / "input.json"
    path.write_text(text)
    with pytest.raises(InputError):
        load_json(path, 10_000)


def test_protect_inputs_and_keep_existing_report_if_replace_fails(tmp_path, monkeypatch):
    path = tmp_path / "file"
    path.write_text("original")
    with pytest.raises(InputError):
        write_report(path, "overwritten", [path])
    with pytest.raises(InputError):
        read_text(path, 1)
    with pytest.raises(InputError):
        read_text(tmp_path, 100)
    path.write_bytes(b"\xff")
    with pytest.raises(InputError):
        read_text(path, 10)
    path.write_text("original")

    def fail(*_):
        raise PermissionError

    monkeypatch.setattr("darthrecon.files.os.replace", fail)
    with pytest.raises(PermissionError):
        write_report(path, "overwritten", [])
    assert path.read_text() == "original"
    assert list(tmp_path.iterdir()) == [path]


def test_cli_snapshot_formats_and_compare(tmp_path, capsys):
    args = [
        "snapshot",
        "--scope",
        str(EXAMPLES / "scope.json"),
        "--source",
        str(EXAMPLES / "observations.json"),
        "--as-of",
        "2026-07-08",
    ]
    output = tmp_path / "result.json"
    assert main([*args, "--format", "json", "-o", str(output)]) == 0
    document = json.loads(output.read_text())
    assert [a["host"] for a in document["assets"]] == [
        "archive.example.test",
        "fleet.example.test",
        "portal.fleet.example.test",
    ]
    assert main(["compare", str(output), str(output), "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["added_assets"] == []
    assert main([*args, "--format", "html"]) == 0
    assert "<h1>DarthRecon" in capsys.readouterr().out
    assert main([*args, "--quiet"]) == 0
    assert capsys.readouterr().out == ""
    assert main([*args, "--dry-run", "-o", str(tmp_path / "skipped")]) == 0
    assert not (tmp_path / "skipped").exists()
    assert main([*args, "--source", str(tmp_path / "missing")]) == 2
    assert main(["snapshot", "--scope", str(EXAMPLES / "scope.json")]) == 2


def test_legacy_hosts_cli_and_report_tampering(tmp_path, capsys):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text(
        "# Scope evidence\nAPI.Fleet.example.test.\napi.fleet.example.test\nbad.test\n"
    )
    scope = EXAMPLES / "scope.json"
    assert main(["snapshot", "--scope", str(scope), "--hosts", str(hosts), "--format", "json"]) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["sources"][0]["state"] == "partial"
    assert result["excluded_records"] == 1
    assert len(result["assets"]) == 1
    result["assets"][0]["host"] = "outside.example.test"
    with pytest.raises(InputError):
        compare(result, result)
    hosts.write_text("{}")
    with pytest.raises(InputError):
        read_snapshot(hosts)


def test_large_duplicate_asset_import_has_one_observation_per_host(tmp_path):
    path = tmp_path / "hosts.txt"
    path.write_text("".join(f"asset-{i % 500}.fleet.example.test\n" for i in range(5000)))
    collection = inventory()
    collection.add_host_list(path)
    assert collection.records == 5000
    assert len(collection.document()["assets"]) == 500


def test_http_ambiguous_hsts_and_unrecognized_csp_are_not_enabled():
    raw = {
        "scheme": "https",
        "port": 443,
        "status": 200,
        "headers": {
            "Strict-Transport-Security": "max-age=invalid; max-age=3600",
            "Content-Security-Policy": "bogus 'none'",
            "Content-Type": "text/html",
        },
    }
    assert http_observation(raw).facts[2:5] == ("absent-or-invalid", "absent", "absent")
    raw["headers"]["Content-Security-Policy"] = "frame-ancestors"
    assert http_observation(raw).facts[4] == "absent"
