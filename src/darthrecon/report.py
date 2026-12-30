"""Human and machine output from the same qualified observations."""

import csv
import io
import json
from html import escape


def render(document: dict, format_name: str) -> str:
    if format_name == "json":
        return json.dumps(document, indent=2) + "\n"
    if document["type"] == "exposure-diff":
        rows = [
            "DarthRecon | Exposure changes",
            f"Snapshots: {document['previous']} -> {document['current']}",
            f"Comparable coverage: {'yes' if document['coverage_comparable'] else 'no'}",
        ]
        for name in (
            "added_assets",
            "removed_assets",
            "unverified_absences",
            "new_observations",
            "missing_observations",
            "unverified_observation_absences",
        ):
            hosts = document[name]
            rows.append(
                f"{name.replace('_', ' ').capitalize()} ({len(hosts)}): {', '.join(hosts[:20])}"
            )
        return "\n".join(rows) + "\n"
    if format_name == "csv":
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(
            ("host", "record", "kind", "service", "details", "relevance", "confidence", "sources")
        )
        for asset in document["assets"]:
            host = asset["host"]
            for observation in asset["observations"]:
                writer.writerow(
                    (
                        host,
                        "observation",
                        observation["kind"],
                        observation["key"],
                        "; ".join(observation["facts"]),
                        "",
                        "",
                        "; ".join(observation["sources"]),
                    )
                )
            for finding in asset["findings"]:
                writer.writerow(
                    (
                        host,
                        "finding",
                        finding["kind"],
                        finding["key"],
                        finding["code"],
                        finding["relevance"],
                        finding["confidence"],
                        "; ".join(finding["sources"]),
                    )
                )
        return output.getvalue()
    if format_name == "html":
        return render_html(document)

    assets = document["assets"]
    findings = sum(len(asset["findings"]) for asset in assets)
    result = [
        f"DarthRecon | Exposure inventory | {document['as_of']}",
        f"{len(assets)} asset(s) | {findings} finding(s) | {document['excluded_records']} excluded record(s)",
        *[
            f"  Source {source['name']}: {source['state']} ({source['captured_on']})"
            for source in document["sources"]
        ],
        "",
        f"{'Asset':<40} {'Observations':>12} {'Findings':>8}",
    ]
    for asset in assets[:30]:
        result.append(
            f"{asset['host']:<40} {len(asset['observations']):>12} {len(asset['findings']):>8}"
        )
    if len(assets) > 30:
        result.append(f"{len(assets) - 30} more asset(s) in structured reports.")
    return "\n".join(result) + "\n"


def render_html(document: dict) -> str:
    out = [
        '<!doctype html><html lang="en"><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>DarthRecon exposure inventory</title>",
        "<style>body{font:1rem system-ui;margin:2rem;color:#15202b}table{border-collapse:collapse}"
        "th,td{border:1px solid #afbac4;padding:.5em;text-align:left}code{overflow-wrap:anywhere}</style>",
        "<h1>DarthRecon exposure inventory</h1>",
        f"<p>Snapshot date <time>{escape(document['as_of'])}</time> | "
        f"{len(document['assets'])} assets | {document['excluded_records']} excluded records</p>",
        "<h2>Sources</h2><ul>",
    ]
    for source in document["sources"]:
        out.append(
            f"<li>{escape(source['name'])} | {escape(source['state'])} | {escape(source['captured_on'])}</li>"
        )
    out.append("</ul><h2>Assets</h2>")
    for asset in document["assets"]:
        out.append(f"<h3>{escape(asset['host'])}</h3><table>")
        out.append(
            "<thead><tr><th>Type</th><th>Service</th><th>Evidence</th><th>Sources</th></tr></thead><tbody>"
        )
        for observation in asset["observations"]:
            cells = (
                observation["kind"],
                observation["key"],
                " | ".join(observation["facts"]),
                ", ".join(observation["sources"]),
            )
            out.append("<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in cells) + "</tr>")
        for finding in asset["findings"]:
            cells = (
                finding["code"],
                finding["key"],
                f"{finding['relevance']} relevance, {finding['confidence']} confidence. {finding['recommendation']}",
                ", ".join(finding["sources"]),
            )
            out.append("<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in cells) + "</tr>")
        out.append("</tbody></table>")
    out.append("</html>")
    return "\n".join(out) + "\n"
