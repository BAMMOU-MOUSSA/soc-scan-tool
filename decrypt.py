"""
Outil de déchiffrement — côté auditeur uniquement.
Usage : python decrypt.py <fichier.enc> <keys/private.pem>
Produit : <fichier.csv> + éventuellement <fichier>_report.json (rapport d'audit)
"""

import csv
import io
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scan.payload_format import decode_scan_file


def decrypt_file(enc_path: str, private_key_path: str) -> bytes:
    """Déchiffre le fichier .enc (payload binaire)."""
    with open(private_key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    with open(enc_path, "rb") as f:
        raw = f.read()

    import struct

    key_len = struct.unpack(">I", raw[:4])[0]
    encrypted_aes_key = raw[4 : 4 + key_len]
    nonce = raw[4 + key_len : 4 + key_len + 12]
    ciphertext = raw[4 + key_len + 12 :]

    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ciphertext, None)


def main():
    if len(sys.argv) != 3:
        print("Usage : python decrypt.py <fichier.enc> <clé_privée.pem>")
        print("Exemple : python decrypt.py scan_DOSSIER_001.enc keys/private.pem")
        sys.exit(1)

    enc_path = sys.argv[1]
    key_path = sys.argv[2]

    if not Path(enc_path).exists():
        print(f"❌ Fichier introuvable : {enc_path}")
        sys.exit(1)

    if not Path(key_path).exists():
        print(f"❌ Clé privée introuvable : {key_path}")
        sys.exit(1)

    print(f"🔓 Déchiffrement de {enc_path}...")
    try:
        data = decrypt_file(enc_path, key_path)
    except Exception as e:
        print(f"❌ Échec du déchiffrement : {e}")
        sys.exit(1)

    text = data.decode("utf-8")
    report, csv_part = decode_scan_file(text)

    output_path = enc_path.replace(".enc", ".csv")
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        f.write(csv_part)

    print(f"✅ CSV exporté : {output_path}")

    if report:
        json_path = enc_path.replace(".enc", "_report.json")
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(report, jf, ensure_ascii=False, indent=2)
        print(f"✅ Rapport d'audit JSON : {json_path}")

    lines = csv_part.splitlines()
    reader = csv.DictReader(lines)
    hosts = list(reader)
    print(f"\n📋 Résumé — {len(hosts)} ligne(s) dans le CSV :")
    print(f"{'IP':<18} {'MAC':<20} {'Hostname':<30} {'Status'}")
    print("-" * 75)
    for h in hosts:
        print(
            f"{h.get('ip',''):<18} {h.get('mac',''):<20} {h.get('hostname',''):<30} {h.get('status','')}"
        )

    if hosts:
        print(f"\nDossier : {hosts[0].get('dossier_id', '')}")
        print(f"Date    : {hosts[0].get('timestamp', '')}")
    if report:
        print("\n--- Rapport (extrait) ---")
        print(f"Profil : {report.get('scan_profile_title', '')}")
        print(f"Sévérité indicative : {report.get('severity_indicative', '')}")
        for r in report.get("recommendations", [])[:5]:
            print(f" • {r}")


if __name__ == "__main__":
    main()
