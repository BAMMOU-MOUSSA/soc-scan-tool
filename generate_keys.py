"""
Étape 1 — À exécuter UNE SEULE FOIS par l'auditeur.
Génère la paire de clés RSA-2048 :
  - keys/public.pem  → sera intégrée dans l'exe envoyé au client
  - keys/private.pem → reste chez l'auditeur, ne jamais partager
"""

import os
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

os.makedirs("keys", exist_ok=True)

# 65537 = exposant public RSA standard ; 2048 bits = taille courante pour l'enveloppe AES
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

with open("keys/private.pem", "wb") as f:
    f.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )

with open("keys/public.pem", "wb") as f:
    f.write(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

print("✅ Clés générées avec succès :")
print("   keys/public.pem  → à intégrer dans l'exe (via config.py)")
print("   keys/private.pem → à garder chez vous, ne jamais partager")
