"""Format fichier avant chiffrement : JSON (rapport) + séparateur + CSV.

Le déchiffrement (web/utils/decrypt_engine.py) parse ce format via decode_scan_file.
Ancien format sans MARKER : tout est traité comme CSV pur (rétrocompatibilité).
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

MARKER = "\n---CSV---\n"


def encode_scan_file(report: dict[str, Any], csv_text: str) -> bytes:
    head = json.dumps(report, ensure_ascii=False, indent=2)
    return (head + MARKER + csv_text).encode("utf-8")


def decode_scan_file(plaintext: str) -> tuple[dict[str, Any] | None, str]:
    """
    Retourne (report ou None, csv_part).
    Ancien format : tout le texte est du CSV sans séparateur.
    """
    if MARKER.strip() in plaintext and MARKER in plaintext:
        meta, csv_part = plaintext.split(MARKER, 1)
        meta = meta.strip()
        try:
            return json.loads(meta), csv_part
        except json.JSONDecodeError:
            return None, plaintext
    return None, plaintext


def csv_from_hosts(hosts: list[dict[str, Any]], fieldnames: list[str]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    w.writeheader()
    for h in hosts:
        row = {k: h.get(k, "") for k in fieldnames}
        w.writerow(row)
    return buf.getvalue()


def union_fieldnames(hosts: list[dict[str, Any]]) -> list[str]:
    """Colonnes CSV : ordre préféré pour la lisibilité, puis clés restantes triées."""
    if not hosts:
        return [
            "ip",
            "mac",
            "hostname",
            "status",
            "scan_profile",
            "scan_method",
            "subnet",
            "local_ip",
            "timestamp",
            "dossier_id",
        ]
    keys: set[str] = set()
    for h in hosts:
        keys.update(h.keys())
    preferred = [
        "ip",
        "mac",
        "hostname",
        "status",
        "scan_ports_services",
        "os_detected",
        "detection_hotes_ping",
        "verif_ldap_ad",
        "verif_snmp",
        "verif_dns",
        "open_ports",
        "services",
        "scan_profile",
        "scan_method",
        "dns_nse",
        "snmp_nse",
        "ldap_nse",
        "subnet",
        "local_ip",
        "timestamp",
        "dossier_id",
        "os_scanner",
    ]
    ordered = [k for k in preferred if k in keys]
    rest = sorted(k for k in keys if k not in ordered)
    return ordered + rest
