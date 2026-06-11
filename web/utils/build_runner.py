from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent.parent


def _pyinstaller_cmd(*args: str) -> list:
    """Même interpréteur que l’app Flask : évite « pyinstaller » absent du PATH."""
    return [sys.executable, "-m", "PyInstaller", *args]


def _windows_to_wsl(path: Path) -> str:
    s = str(path).replace("\\", "/")
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        s = f"/mnt/{drive}/{s[3:]}"
    return s


def _emit_result(
    ok: bool, target: str, title: str, detail: str, code: int | None = None
):
    payload = {
        "ok": ok,
        "target": target,
        "title": title,
        "detail": detail,
    }
    if code is not None:
        payload["code"] = code
    yield f"data: __BUILD_RESULT__:{json.dumps(payload, ensure_ascii=False)}\n\n"


def stream_build(os_target: str):
    """
    Generator that yields SSE-formatted lines from the PyInstaller build.
    os_target: 'windows' or 'linux'
    """
    if os_target == "windows":
        cmd = _pyinstaller_cmd(
            "--onefile",
            "--noconsole",
            "--name",
            "SOC-Scanner",
            "--collect-submodules",
            "scan",
            "main.py",
        )
        yield "data: >>> Compilation Windows — démarrage de PyInstaller…\n\n"
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(PROJECT_ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            for line in proc.stdout:
                yield f"data: {line.rstrip()}\n\n"
            proc.wait()
            if proc.returncode == 0:
                yield "data: — PyInstaller s’est terminé sans erreur (code 0).\n\n"
                yield from _emit_result(
                    True,
                    "windows",
                    "Compilation Windows réussie",
                    "L’exécutable SOC-Scanner.exe a été généré dans le dossier dist/. "
                    "Vous pouvez le transmettre aux postes clients pour l’audit réseau.",
                )
            else:
                rc = proc.returncode
                yield f"data: — PyInstaller : échec (code de sortie {rc}).\n\n"
                yield from _emit_result(
                    False,
                    "windows",
                    "Échec de la compilation Windows",
                    f"PyInstaller s’est arrêté avec le code {rc}. "
                    "Les lignes ci-dessus indiquent en général la cause "
                    "(module manquant, erreur dans main.py ou config, espace disque, etc.).",
                    code=rc,
                )
        except FileNotFoundError:
            yield f"data: — Impossible de lancer Python : {sys.executable}\n\n"
            yield from _emit_result(
                False,
                "windows",
                "Compilation Windows interrompue",
                f"L’interpréteur Python n’a pas été trouvé ({sys.executable}). "
                "Vérifiez l’installation de Python et que vous lancez l’application "
                "avec le même environnement.",
                code=None,
            )

    elif os_target == "linux":
        wsl_path = _windows_to_wsl(PROJECT_ROOT)
        # Pas de venv WSL : évite python3-venv / ensurepip manquant sur Ubuntu minimal.
        # Sur Ubuntu 24.04 (PEP 668), le 2e pip accepte l’installation hors venv.
        bash_cmd = (
            f"set -e; cd '{wsl_path}' && "
            f"(python3 -m pip install -q pyinstaller cryptography || "
            f"python3 -m pip install -q --break-system-packages pyinstaller cryptography) && "
            f"python3 -m PyInstaller --onefile --name SOC-Scanner-Linux "
            f"--collect-submodules scan main.py 2>&1"
        )
        distro = (os.environ.get("SOC_SCAN_WSL_DISTRO") or "").strip()
        if distro:
            cmd = ["wsl", "-d", distro, "--", "bash", "-c", bash_cmd]
            yield f"data: >>> WSL — distribution « {distro} » (variable SOC_SCAN_WSL_DISTRO)\n\n"
        else:
            cmd = ["wsl", "--", "bash", "-c", bash_cmd]
            yield "data: >>> WSL — distribution par défaut (voir wsl -l -v)\n\n"
        yield "data: >>> Compilation Linux — démarrage dans WSL…\n\n"
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            for line in proc.stdout:
                yield f"data: {line.rstrip()}\n\n"
            proc.wait()
            if proc.returncode == 0:
                yield "data: — Script WSL terminé sans erreur (code 0).\n\n"
                yield from _emit_result(
                    True,
                    "linux",
                    "Compilation Linux réussie",
                    "Le binaire SOC-Scanner-Linux a été généré dans dist/. "
                    "Il est destiné aux postes sous Linux (droits d’exécution : chmod +x).",
                )
            else:
                rc = proc.returncode
                rc_txt = str(rc) if rc is not None else "inconnu"
                yield f"data: — WSL / PyInstaller : échec (code de sortie {rc_txt}).\n\n"
                yield from _emit_result(
                    False,
                    "linux",
                    "Échec de la compilation Linux",
                    f"Le processus dans WSL s’est arrêté avec le code {rc_txt}. "
                    "Consultez le journal ci-dessus (PyInstaller, chemins /mnt). "
                    "Si pip manque : dans WSL, exécutez "
                    "`sudo apt update && sudo apt install -y python3-pip`. "
                    "Si ensurepip / venv est mentionné : cette build n’utilise plus venv ; relancez après cette mise à jour.",
                    code=rc if isinstance(rc, int) else None,
                )
        except FileNotFoundError:
            yield "data: — La commande « wsl » est introuvable sur ce système.\n\n"
            yield from _emit_result(
                False,
                "linux",
                "Compilation Linux impossible",
                "WSL (Windows Subsystem for Linux) n’est pas disponible ou n’est pas dans le PATH. "
                "Installez WSL et une distribution (ex. Ubuntu), puis réessayez.",
                code=None,
            )

    else:
        yield f"data: ❌ Cible inconnue : {os_target}\n\n"
        yield from _emit_result(
            False,
            os_target,
            "Compilation annulée",
            "La cible demandée n’est pas prise en charge (attendu : windows ou linux).",
            code=None,
        )

    yield "data: __DONE__\n\n"


def build_status() -> dict:
    win = PROJECT_ROOT / "dist" / "SOC-Scanner.exe"
    lin = PROJECT_ROOT / "dist" / "SOC-Scanner-Linux"
    return {
        "windows": win.exists(),
        "linux": lin.exists(),
    }


def delete_build_artifact(os_target: str) -> bool:
    """
    Supprime l'exécutable dans dist/ pour 'windows' ou 'linux'.
    Retourne True si un fichier a été supprimé.
    """
    paths = {
        "windows": PROJECT_ROOT / "dist" / "SOC-Scanner.exe",
        "linux": PROJECT_ROOT / "dist" / "SOC-Scanner-Linux",
    }
    if os_target not in paths:
        return False
    path = paths[os_target]
    if path.is_file():
        path.unlink()
        return True
    return False
