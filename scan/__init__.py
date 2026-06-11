"""
Scan réseau modulaire : profils Nmap, rapport d'audit, export CSV + JSON.

Pipeline : run_nmap_for_profile → enrich_dns_snmp_probes → enrich_rows → build_report → encode_scan_file.
Le résultat (bytes UTF-8) est ensuite chiffré dans main.py avant envoi email.
"""

from __future__ import annotations

import platform
import time
from typing import Any

from scan.ad_collect import collect_ad_inventory
from scan.nmap_ops import (
    enrich_dns_snmp_probes,
    enrich_rows,
    get_nmap_version,
    run_nmap_for_profile,
)
from scan.payload_format import csv_from_hosts, encode_scan_file, union_fieldnames
from scan.profiles import get_profile
from scan.report import build_report


def run_network_audit(
    subnet: str,
    local_ip: str,
    timestamp: str,
    dossier_id: str,
    profile_id: str,
    dns_brute_domain: str = "",
) -> tuple[bytes, int]:
    """
    Orchestration complète : Nmap (ou repli) → enrichissements → rapport → fichier encodable.

    Appelée depuis ``main.py`` sur la machine cliente. Retourne
    ``(payload_utf8_bytes, nombre_de_lignes_hôtes)`` pour chiffrement / email.

    Étapes courantes :
      1. ``run_nmap_for_profile`` : liste d’hôtes + méthode + sortie dns-brute éventuelle.
      2. ``collect_ad_inventory`` : uniquement profil SOC complet (hors discovery).
      3. ``enrich_dns_snmp_probes`` / ``enrich_rows`` : colonnes CSV / dérivés.
      4. ``build_report`` + ``encode_scan_file`` : JSON + CSV dans un seul flux texte.
    """
    t0 = time.perf_counter()
    profile = get_profile(profile_id)
    # method = voie technique (nmap_xml, nmap_grepable, arp_fallback, …).
    hosts, method, dns_brute_out = run_nmap_for_profile(
        subnet, profile.id, dns_brute_domain=dns_brute_domain
    )
    ad_inventory: dict[str, Any] = {"status": "not_collected"}
    if profile.id in ("soc_full_fast", "soc_full_deep"):
        # Inventaire AD local ; voir scan/ad_collect.py (indépendant de Nmap).
        ad_inventory = collect_ad_inventory()
    # Sondes DNS/SNMP complémentaires sur les lignes déjà trouvées.
    enrich_dns_snmp_probes(hosts, probe_domain=dns_brute_domain)
    # Libellés et champs calculés selon le profil (ex. colonnes rapport).
    hosts = enrich_rows(hosts, profile, method)
    # Métadonnées communes à chaque ligne CSV (traçabilité dossier / machine)
    for h in hosts:
        h["subnet"] = subnet
        h["local_ip"] = local_ip
        h["timestamp"] = timestamp
        h["dossier_id"] = dossier_id

    duration = time.perf_counter() - t0
    # Hôtes pour lesquels la phase « ping » initiale a vu la machine (libellé « Oui — … »)
    ping_up = sum(1 for h in hosts if "Oui" in (h.get("detection_hotes_ping") or ""))
    report = build_report(
        profile=profile,
        subnet=subnet,
        local_ip=local_ip,
        timestamp=timestamp,
        dossier_id=dossier_id,
        duration_sec=duration,
        nmap_version=get_nmap_version(),
        os_name=platform.system() + " " + platform.release(),
        scan_method=method,
        hosts=hosts,
        dns_brute_output=dns_brute_out,
        ping_hosts_detected=ping_up,
        ad_inventory=ad_inventory,
    )
    fn = union_fieldnames(hosts)
    csv_text = csv_from_hosts(hosts, fn)
    # Un seul fichier logique : JSON (rapport) + marqueur + CSV (détail hôtes)
    payload = encode_scan_file(report, csv_text)
    return payload, len(hosts)
