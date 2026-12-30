"""Project captured evidence onto the fields used by exposure rules."""

import ipaddress
import re
from dataclasses import dataclass
from datetime import date

from darthrecon.files import InputError, fields, items, one_of
from darthrecon.scope import hostname

KINDS = {"inventory", "dns", "http", "tls"}
STATES = {"complete", "partial", "unavailable"}
TLS_PROTOCOLS = {"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3", "unknown"}
RECORD_TYPES = {"A", "AAAA", "CNAME", "MX", "NS", "TXT"}
_SOURCE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_HSTS = re.compile(r"max-age\s*=\s*([0-9]{1,20})", re.I)
_CSP_DIRECTIVES = {
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "font-src",
    "connect-src",
    "media-src",
    "object-src",
    "frame-src",
    "child-src",
    "worker-src",
    "form-action",
    "base-uri",
    "frame-ancestors",
    "manifest-src",
    "sandbox",
    "upgrade-insecure-requests",
    "require-trusted-types-for",
    "trusted-types",
}
_TECH = re.compile(r"\b(nginx|apache|cloudflare|caddy|iis|express|php|gunicorn|envoy)\b", re.I)
_HEADER = re.compile(r"[a-z0-9!#$%&'*+.^_`|~-]{1,100}")


@dataclass(frozen=True, slots=True)
class Observation:
    kind: str
    key: str
    facts: tuple[str, ...]


def identifier(value: object) -> str:
    if not isinstance(value, str) or _SOURCE.fullmatch(value) is None:
        raise InputError("invalid source name")
    return value


def calendar_date(value: object) -> date:
    if not isinstance(value, str) or _DATE.fullmatch(value) is None:
        raise InputError("expected a date in YYYY-MM-DD format")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise InputError("invalid calendar date") from exc


def port(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise InputError("invalid service port")
    return value


def dns_observation(raw: object) -> Observation:
    entry = fields(raw, {"record_type", "value"})
    kind = one_of(entry["record_type"], RECORD_TYPES)
    value = entry["value"]
    if not isinstance(value, str) or len(value) > 1024:
        raise InputError("invalid DNS record value")
    if kind == "TXT":
        return Observation("dns", kind, ("present",))
    if kind in {"A", "AAAA"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise InputError("invalid DNS address") from exc
        if address.version != (4 if kind == "A" else 6) or "%" in value:
            raise InputError("DNS record and address family differ")
        classification = "global" if address.is_global else "non-global"
        return Observation("dns", kind, (str(address), classification))
    if kind == "MX":
        parts = value.split()
        if len(parts) != 2 or not re.fullmatch(r"[0-9]{1,5}", parts[0]):
            raise InputError("MX record must contain priority and hostname")
        priority = int(parts[0])
        if priority > 65535:
            raise InputError("invalid MX priority")
        target = "." if parts[1] == "." and priority == 0 else hostname(parts[1])
        return Observation("dns", kind, (str(priority), target))
    return Observation("dns", kind, (hostname(value),))


def matches_name(pattern: object, host: str) -> bool:
    if isinstance(pattern, str) and pattern.startswith("*."):
        suffix = hostname(pattern[2:])
        return host.partition(".")[2] == suffix
    return hostname(pattern) == host


def tls_observation(raw: object, host: str) -> Observation:
    entry = fields(
        raw, {"port", "protocol", "expires_on", "dns_names", "trust"}, {"fingerprint_sha256"}
    )
    service = port(entry["port"])
    protocol = one_of(entry["protocol"], TLS_PROTOCOLS)
    expiry = calendar_date(entry["expires_on"])
    names = items(entry["dns_names"], 256)
    matches = [matches_name(pattern, host) for pattern in names]
    name_state = "match" if any(matches) else "mismatch" if names else "unknown"
    trust = one_of(entry["trust"], {"verified", "untrusted", "unknown"})
    facts = (protocol, expiry.isoformat(), name_state, trust)
    if "fingerprint_sha256" in entry:
        fingerprint = entry["fingerprint_sha256"]
        if (
            not isinstance(fingerprint, str)
            or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        ):
            raise InputError("invalid SHA-256 certificate fingerprint")
        facts += (fingerprint.lower(),)
    return Observation("tls", str(service), facts)


def http_observation(raw: object) -> Observation:
    entry = fields(raw, {"scheme", "port", "status", "headers"})
    scheme = one_of(entry["scheme"], {"http", "https"})
    service = port(entry["port"])
    status = entry["status"]
    if type(status) is not int or not 200 <= status <= 599:
        raise InputError("expected a final HTTP status")
    if not isinstance(entry["headers"], dict) or len(entry["headers"]) > 128:
        raise InputError("expected a bounded HTTP header object")
    headers: dict[str, str] = {}
    for name, value in entry["headers"].items():
        name = name.lower()
        if (
            _HEADER.fullmatch(name) is None
            or name in headers
            or not isinstance(value, str)
            or len(value) > 8192
            or any(ord(character) < 32 and character != "\t" for character in value)
        ):
            raise InputError("invalid or duplicate HTTP header")
        headers[name] = value.strip()

    age_directives = [
        directive.strip()
        for directive in headers.get("strict-transport-security", "").split(";")
        if directive.partition("=")[0].strip().lower() == "max-age"
    ]
    age = _HSTS.fullmatch(age_directives[0]) if len(age_directives) == 1 else None
    hsts = "enabled" if age and int(age[1]) > 0 else "absent-or-invalid"
    directives = {}
    for clause in headers.get("content-security-policy", "").split(";"):
        parts = clause.split()
        if parts:
            directives.setdefault(parts[0].lower(), parts[1:])
    xfo = headers.get("x-frame-options", "").lower() in {"deny", "sameorigin"}
    mime = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    html = mime in {"text/html", "application/xhtml+xml"}
    tech = sorted(
        {
            match.lower()
            for key in ("server", "x-powered-by")
            for match in _TECH.findall(headers.get(key, ""))
        }
    )
    return Observation(
        "http",
        f"{scheme}:{service}",
        (
            str(status),
            "html" if html else "other",
            hsts,
            "present" if _CSP_DIRECTIVES.intersection(directives) else "absent",
            "present" if xfo or directives.get("frame-ancestors") else "absent",
            *tech,
        ),
    )


def parse_observation(kind: str, raw: object, host: str) -> Observation:
    if kind == "dns":
        return dns_observation(raw)
    if kind == "tls":
        return tls_observation(raw, host)
    if kind == "http":
        return http_observation(raw)
    fields(raw, set())
    return Observation("inventory", "host", ())
