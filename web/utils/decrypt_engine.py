from __future__ import annotations

import csv
import io
import struct
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scan.payload_format import decode_scan_file

DEFAULT_PRIVATE_KEY = PROJECT_ROOT / "keys" / "private.pem"


def _normalize_dns_snmp_fields(hosts: list[dict[str, Any]]) -> None:
    """
    Garantit verif_dns / verif_snmp non vides après import CSV (anciens .enc,
    colonnes manquantes, ou valeurs vides).
    """
    for h in hosts:
        dns = (h.get("verif_dns") or h.get("dns_nse") or "").strip()
        snmp = (h.get("verif_snmp") or h.get("snmp_nse") or "").strip()
        op = (h.get("open_ports") or "").lower()
        sv = (h.get("services") or "").lower()

        def _has_port(p: str) -> bool:
            return f"{p}/tcp" in op or f"{p}/udp" in op or f";{p}" in op

        if not dns:
            if _has_port("53") or "domain" in sv:
                h["verif_dns"] = (
                    "Service DNS détecté (ports/services) mais sortie NSE absente "
                    "ou non importée — vérifier filtrage, timeout ou politique DNS."
                )
            else:
                h["verif_dns"] = (
                    "Aucune donnée DNS dans l’export (scan léger, hôte sans 53, "
                    "ou scripts NSE sans résultat)."
                )
        else:
            h["verif_dns"] = dns

        if not snmp:
            if _has_port("161") or "snmp" in sv:
                h["verif_snmp"] = (
                    "Service SNMP détecté (port 161) mais sortie NSE absente "
                    "ou non importée — ACL, SNMPv3 only, ou UDP filtré."
                )
            else:
                h["verif_snmp"] = (
                    "Aucune donnée SNMP dans l’export (161 non vu, communauté refusée, "
                    "ou scripts NSE sans résultat)."
                )
        else:
            h["verif_snmp"] = snmp


def decrypt(
    enc_bytes: bytes, private_key_bytes: bytes = None
) -> tuple[list, dict | None]:
    """
    Déchiffre un .enc. Retourne (lignes CSV comme liste de dicts, rapport JSON ou None).
    """
    if private_key_bytes is None:
        if not DEFAULT_PRIVATE_KEY.exists():
            raise ValueError("Clé privée introuvable. Uploadez keys/private.pem.")
        private_key_bytes = DEFAULT_PRIVATE_KEY.read_bytes()

    try:
        private_key = serialization.load_pem_private_key(
            private_key_bytes, password=None
        )
    except Exception as e:
        raise ValueError(f"Impossible de lire la clé privée : {e}")

    if len(enc_bytes) < 4:
        raise ValueError("Fichier .enc invalide ou corrompu.")

    key_len = struct.unpack(">I", enc_bytes[:4])[0]
    if len(enc_bytes) < 4 + key_len + 12:
        raise ValueError("Fichier .enc trop court ou corrompu.")

    encrypted_aes_key = enc_bytes[4 : 4 + key_len]
    nonce = enc_bytes[4 + key_len : 4 + key_len + 12]
    ciphertext = enc_bytes[4 + key_len + 12 :]

    try:
        aes_key = private_key.decrypt(
            encrypted_aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception:
        raise ValueError("Clé privée incorrecte ou fichier corrompu.")

    try:
        aesgcm = AESGCM(aes_key)
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise ValueError(
            "Authentification échouée — fichier modifié ou clé incorrecte."
        )

    text = plaintext.decode("utf-8")
    report, csv_part = decode_scan_file(text)
    hosts = list(csv.DictReader(io.StringIO(csv_part)))
    _normalize_dns_snmp_fields(hosts)
    return hosts, report
