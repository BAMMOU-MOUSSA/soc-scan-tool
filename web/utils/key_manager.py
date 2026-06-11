from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

PROJECT_ROOT = Path(__file__).parent.parent.parent
KEYS_DIR = PROJECT_ROOT / "keys"


def generate_keys() -> str:
    """Generate RSA-2048 key pair. Returns public key PEM content."""
    KEYS_DIR.mkdir(exist_ok=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    (KEYS_DIR / "private.pem").write_bytes(private_pem)
    (KEYS_DIR / "public.pem").write_bytes(public_pem)

    return public_pem.decode("utf-8").strip()


def delete_keys() -> int:
    """Supprime keys/public.pem et keys/private.pem s'ils existent. Retourne le nombre de fichiers supprimés."""
    removed = 0
    for name in ("public.pem", "private.pem"):
        path = KEYS_DIR / name
        if path.is_file():
            path.unlink()
            removed += 1
    return removed


def keys_status() -> dict:
    pub = KEYS_DIR / "public.pem"
    priv = KEYS_DIR / "private.pem"
    return {
        "public_exists": pub.exists(),
        "private_exists": priv.exists(),
        "public_content": (
            pub.read_text(encoding="utf-8").strip() if pub.exists() else ""
        ),
        "public_mtime": pub.stat().st_mtime if pub.exists() else None,
        "private_mtime": priv.stat().st_mtime if priv.exists() else None,
    }
