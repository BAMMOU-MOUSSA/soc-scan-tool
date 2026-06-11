"""Synthèse audit, recommandations SOC, niveau de criticité indicatif.

Les comptages « ldap_like », « snmp_like », « dns_script_hits » servent au JSON
`findings` et à enrichir les recommandations textuelles (pas une notation CVE).
"""

from __future__ import annotations

from typing import Any

from scan.ethics import ETHICS_NOTICE, MITRE_REF, PASSIVE_LISTEN_NOTE
from scan.profiles import ScanProfile

TOOL_VERSION = "1.1.0"


def build_report(
    *,
    profile: ScanProfile,
    subnet: str,
    local_ip: str,
    timestamp: str,
    dossier_id: str,
    duration_sec: float,
    nmap_version: str,
    os_name: str,
    scan_method: str,
    hosts: list[dict[str, Any]],
    dns_brute_output: str = "",
    ping_hosts_detected: int = 0,
    ad_inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    # Hôtes exploitables (exclut les lignes d'erreur pure du repli ARP)
    n_hosts = len([h for h in hosts if h.get("status") != "error"])
    # Heuristiques : ports ou sorties NSE contenant des indices LDAP / SNMP / DNS
    ldap_open = sum(
        1
        for h in hosts
        if "389" in (h.get("open_ports") or "")
        or (h.get("ldap_nse") or "").strip()
        or (h.get("verif_ldap_ad") or "").strip()
    )
    snmp_open = sum(
        1
        for h in hosts
        if "161" in (h.get("open_ports") or "")
        or (h.get("snmp_nse") or "").strip()
        or (h.get("verif_snmp") or "").strip()
    )
    dns_hints = sum(
        1
        for h in hosts
        if (h.get("dns_nse") or "").strip() or (h.get("verif_dns") or "").strip()
    )

    recommendations: list[str] = [
        "Vérifier que seuls les équipements autorisés répondent sur le segment scanné.",
        "Isoler ou filtrer les services d'administration (LDAP, SNMP) exposés inutilement sur le LAN.",
    ]
    if snmp_open:
        recommendations.append(
            "SNMP exposé : utiliser SNMPv3, restreindre par ACL, désactiver les communautés par défaut."
        )
    if ldap_open:
        recommendations.append(
            "LDAP/AD joignable : durcir l'authentification, audits réguliers des bindings anonymes."
        )
    if dns_hints:
        recommendations.append(
            "Données DNS collectées : vérifier la cohérence avec l'inventaire d'actifs attendu."
        )
    if ad_inventory and ad_inventory.get("status") == "ok":
        ous_count = int(ad_inventory.get("ous_count") or 0)
        gpo_count = int(ad_inventory.get("gpo_count") or 0)
        users_count = int(ad_inventory.get("users_count") or 0)
        if ous_count or gpo_count or users_count:
            parts = [
                f"{ous_count} OU",
                f"{gpo_count} GPO",
            ]
            if users_count:
                trunc = bool(ad_inventory.get("users_truncated"))
                parts.append(
                    f"{users_count} comptes utilisateur énumérés"
                    + (" (liste tronquée)" if trunc else "")
                )
            recommendations.append("Collecte AD locale : " + ", ".join(parts) + ".")
    elif ad_inventory and ad_inventory.get("status") in ("partial", "error"):
        recommendations.append(
            "Collecte AD avancée incomplète : vérifier modules PowerShell ActiveDirectory/GroupPolicy."
        )

    # Compat : l'ancien id « soc_full » peut encore apparaître dans d'anciens rapports ;
    # côté scan actuel, get_profile() renvoie plutôt soc_full_fast.
    if profile.id == "soc_full" and not (ldap_open or snmp_open):
        recommendations.append(
            "Aucun service LDAP/SNMP évident détecté sur les ports testés — valider avec l'inventaire réseau."
        )

    risk_global = "faible"
    if profile.id == "soc_full":
        risk_global = "moyen à élevé" if (ldap_open + snmp_open) > 0 else "moyen"
    elif profile.id == "soc_light":
        risk_global = "faible"

    return {
        "tool_version": TOOL_VERSION,
        "report_schema": 1,
        "timestamp": timestamp,
        "dossier_id": dossier_id,
        "subnet": subnet,
        "local_ip": local_ip,
        "scan_profile": profile.id,
        "scan_profile_title": profile.title,
        "profile_objective": profile.objective,
        "profile_risk": profile.risk,
        "profile_duration_hint": profile.duration_hint,
        "duration_seconds": round(duration_sec, 2),
        "nmap_version": nmap_version,
        "os_scanner": os_name,
        "scan_method": scan_method,
        "hosts_up_count": n_hosts,
        "ping_hosts_positive": ping_hosts_detected,
        "dns_brute_output": (dns_brute_output or "")[:15000],
        "ad_inventory": ad_inventory or {"status": "not_collected"},
        "findings": {
            "ldap_like": ldap_open,
            "snmp_like": snmp_open,
            "dns_script_hits": dns_hints,
        },
        "severity_indicative": risk_global,
        "mitre_note": MITRE_REF,
        "ethics": ETHICS_NOTICE,
        "passive_listen_note": PASSIVE_LISTEN_NOTE,
        "recommendations": recommendations[:6],
    }
