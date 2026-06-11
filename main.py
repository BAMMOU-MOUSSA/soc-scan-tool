"""
Étape 3 — Script principal compilé en exe et envoyé au client.
Workflow : scan réseau (profils Nmap + rapport) → chiffrement AES-256-GCM + RSA-2048 → envoi email
"""

import os
import sys
import struct
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email.mime.text import MIMEText
from email import encoders
from datetime import datetime

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import (
    PUBLIC_KEY_PEM,
    DESTINATAIRE_EMAIL,
    SMTP_HOST,
    SMTP_PORT,
    SMTP_USER,
    SMTP_PASSWORD,
    DOSSIER_ID,
)

try:
    from config import NMAP_SCAN_PROFILE, AUDIT_DNS_DOMAIN
except ImportError:
    NMAP_SCAN_PROFILE = "soc_full_fast"
    AUDIT_DNS_DOMAIN = ""

from scan import run_network_audit
from scan.local_net import get_local_subnet


def encrypt_data(data: bytes) -> bytes:
    """
    Chiffrement hybride :
      1. Génère une clé AES-256 aléatoire
      2. Chiffre les données avec AES-256-GCM
      3. Chiffre la clé AES avec RSA-2048-OAEP
    """
    pem_clean = PUBLIC_KEY_PEM.strip().replace("\r\n", "\n").replace("\r", "\n")
    public_key = serialization.load_pem_public_key(pem_clean.encode())

    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, data, None)

    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    key_len = struct.pack(">I", len(encrypted_aes_key))
    return key_len + encrypted_aes_key + nonce + ciphertext


def send_email(encrypted_data: bytes, timestamp: str, nb_hosts: int):
    """Envoie le fichier chiffré par email à l'auditeur."""
    msg = MIMEMultipart()
    msg["From"] = SMTP_USER
    msg["To"] = DESTINATAIRE_EMAIL
    msg["Subject"] = f"[SOC-SCAN] Résultat scan — Dossier {DOSSIER_ID} — {timestamp}"

    body = (
        f"Résultat de scan automatique (rapport JSON + CSV dans le fichier chiffré).\n\n"
        f"Dossier : {DOSSIER_ID}\n"
        f"Date : {timestamp}\n"
        f"Hôtes détectés : {nb_hosts}\n\n"
        f"Déchiffrez avec l'outil web ou decrypt.py pour afficher le rapport d'audit et le détail."
    )
    msg.attach(MIMEText(body, "plain"))

    filename = f"scan_{DOSSIER_ID}_{timestamp.replace(':', '-').replace(' ', '_')}.enc"
    part = MIMEBase("application", "octet-stream")
    part.set_payload(encrypted_data)
    encoders.encode_base64(part)
    part.add_header("Content-Disposition", f"attachment; filename={filename}")
    msg.attach(part)

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.starttls()
        server.login(SMTP_USER, SMTP_PASSWORD)
        server.send_message(msg)


def _pause_end(email_sent: bool, send_error: str = "", fallback_path: str = "") -> None:
    try:
        tty = sys.stdin is not None and sys.stdin.isatty()
    except (RuntimeError, AttributeError, OSError):
        tty = False

    if tty:
        try:
            input("\nAppuyez sur Entrée pour fermer...")
        except (RuntimeError, EOFError, OSError):
            pass
        return

    if sys.platform == "win32":
        try:
            import ctypes

            if email_sent:
                text = (
                    "Scan terminé.\n\n"
                    "Les résultats chiffrés ont été envoyés par e-mail.\n"
                    "Si l'auditeur ne voit rien : vérifier les spams ou le dossier « Courrier indésirable »."
                )
                flags = 0x40
            else:
                detail = (send_error or "Erreur inconnue")[:900]
                extra = (
                    f"\n\nFichier créé à côté du programme :\n{fallback_path}"
                    if fallback_path
                    else ""
                )
                text = (
                    "L'envoi par e-mail a échoué.\n\n"
                    f"{detail}{extra}\n\n"
                    "Envoyez le fichier .enc à l'auditeur manuellement (clé USB, lien sécurisé, etc.)."
                )
                flags = 0x30
            ctypes.windll.user32.MessageBoxW(0, text, "SOC Scanner", flags)
        except Exception:
            pass


def main():
    print("🔍 Démarrage du scan réseau (profil : %s)..." % NMAP_SCAN_PROFILE)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    subnet, local_ip = get_local_subnet()
    print(f"   Sous-réseau détecté : {subnet}")

    raw_payload, nb_hosts = run_network_audit(
        subnet,
        local_ip,
        timestamp,
        DOSSIER_ID,
        NMAP_SCAN_PROFILE,
        dns_brute_domain=AUDIT_DNS_DOMAIN,
    )
    print(f"   {nb_hosts} hôte(s) dans l'export")

    print("🔒 Chiffrement du résultat...")
    encrypted = encrypt_data(raw_payload)

    print("📧 Envoi par email...")
    email_sent = False
    send_error = ""
    fallback_path = ""
    try:
        send_email(encrypted, timestamp, nb_hosts)
        email_sent = True
        print("✅ Résultat envoyé avec succès. Merci.")
    except Exception as e:
        send_error = str(e)
        print(f"❌ Erreur lors de l'envoi : {e}")
        fallback_path = (
            f"scan_{DOSSIER_ID}_{timestamp.replace(':', '-').replace(' ', '_')}.enc"
        )
        try:
            base = (
                os.path.dirname(sys.executable)
                if getattr(sys, "frozen", False)
                else os.getcwd()
            )
            fallback_path = os.path.join(base, os.path.basename(fallback_path))
            with open(fallback_path, "wb") as f:
                f.write(encrypted)
            print(f"   Fichier sauvegardé localement : {fallback_path}")
            print("   Veuillez l'envoyer manuellement à votre auditeur.")
        except OSError as w:
            send_error = f"{send_error} — sauvegarde locale impossible : {w}"
            fallback_path = ""

    _pause_end(email_sent, send_error, fallback_path)


if __name__ == "__main__":
    main()
