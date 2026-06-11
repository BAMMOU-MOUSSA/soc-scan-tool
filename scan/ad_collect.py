"""Collecte AD locale (Windows/Linux) : domaine, OU, GPO et utilisateurs.

Flux d’appel (pour te repérer dans le projet) :
    scan/__init__.py : run_network_audit()
        → si profil « SOC complet », appelle collect_ad_inventory()
        → le dict retourné est injecté dans le rapport JSON (clé ad_inventory).

Ce module ne lance pas Nmap : il interroge uniquement l’AD depuis la machine
qui exécute le scan (PowerShell sur Windows, ldapsearch sur Linux/macOS).

Profil SOC complet : énumération GPO/utilisateurs (listes bornées) + liens gPLink.

Règles « best-effort » :
- Le scan réseau continue même si cette collecte échoue.
- Les erreurs remontent dans le dict (status, *_error) pour le rapport.
"""

from __future__ import annotations

import json
import os
import platform
import re
import socket
import subprocess
from typing import Any


def _extract_ldap_values(stdout: str, attr: str) -> list[str]:
    """
    Agrège toutes les valeurs d’un même attribut sur toute la sortie ldapsearch.

    Utile quand le LDIF mélange plusieurs entrées mais on veut juste une liste
    plate (ex. tous les distinguishedName des OU). Pour une entrée = un objet,
    préférer _ldif_entries + _ldif_first_attr.
    Gère les continuations LDIF (lignes commençant par un espace).
    """
    values: list[str] = []
    prefix = f"{attr}:"
    current: list[str] = []
    current_attr = ""
    for raw in (stdout or "").splitlines():
        line = raw.rstrip("\r\n")
        if not line.strip():
            if current_attr == attr and current:
                values.append("".join(current).strip())
            current = []
            current_attr = ""
            continue
        if line.startswith(" "):
            if current:
                current.append(line[1:])
            continue
        if current_attr == attr and current:
            values.append("".join(current).strip())
            current = []
            current_attr = ""
        if line.startswith(prefix):
            current_attr = attr
            current.append(line[len(prefix) :].lstrip())
    if current_attr == attr and current:
        values.append("".join(current).strip())
    return [v for v in values if v]


def _ldif_entries(stdout: str) -> list[str]:
    """Découpe la sortie « ldapsearch -LLL » : une chaîne par entrée LDAP (commence par dn:)."""
    blocks: list[str] = []
    for chunk in re.split(r"\n\n+", (stdout or "").strip()):
        c = chunk.strip()
        if c.lower().startswith("dn:"):
            blocks.append(c)
    return blocks


def _ldif_first_attr(entry: str, attr: str) -> str:
    """Lit la première valeur d’un attribut dans un bloc LDIF d’une seule entrée."""
    want = attr.lower()
    for raw in entry.splitlines():
        line = raw.rstrip("\r\n")
        if line.startswith(" "):
            continue
        key, _, rest = line.partition(":")
        if key.strip().lower() == want:
            return rest.lstrip()
    return ""


def _collect_windows(timeout_sec: int) -> dict[str, Any]:
    """
    Inventaire AD via PowerShell (machine Windows jointe au domaine, RSAT idéal).

    Enchaîne des blocs try/catch indépendants :
      1) domaine + OU ; 2) GPO (Get-GPO) ; 3) utilisateurs (Get-ADUser) ;
      4) OUs avec gPLink (liens de stratégies). Puis parse le JSON stdout.
    """
    # Script exécuté dans un seul processus powershell -Command "..." (timeout côté Python).
    ps_script = r"""
$ErrorActionPreference = "Stop"
$MaxGpoList = 2000
$MaxUserList = 2000
$MaxUserQuery = 5001
$MaxGpoLinkOu = 40
$res = [ordered]@{
  status = "ok"
  domain = ""
  forest = ""
  machine = $env:COMPUTERNAME
  ous_count = 0
  gpo_count = 0
  sample_ous = @()
  enumerated_ous = @()
  sample_gpos = @()
  enumerated_gpos = @()
  gpo_enumeration_truncated = $false
  users_count = 0
  enumerated_users = @()
  users_truncated = $false
  gpo_links_sample = @()
}

try {
  Import-Module ActiveDirectory -ErrorAction Stop
  $d = Get-ADDomain
  $res.domain = [string]$d.DNSRoot
  $res.forest = [string]$d.Forest
  $ous = Get-ADOrganizationalUnit -Filter * -ResultSetSize 3000 |
         Select-Object -ExpandProperty DistinguishedName
  $res.ous_count = @($ous).Count
  $res.enumerated_ous = @($ous)
  $res.sample_ous = @($ous | Select-Object -First 20)
} catch {
  $res.status = "partial"
  $res.ad_error = $_.Exception.Message
}

try {
  Import-Module GroupPolicy -ErrorAction Stop
  $gpoObjs = @(Get-GPO -All | Select-Object DisplayName, Id, GpoStatus)
  $res.gpo_count = $gpoObjs.Count
  if ($res.gpo_count -gt $MaxGpoList) {
    $res.gpo_enumeration_truncated = $true
    $slice = $gpoObjs | Select-Object -First $MaxGpoList
  } else {
    $slice = $gpoObjs
  }
  $res.enumerated_gpos = @($slice | ForEach-Object {
    [ordered]@{
      displayName = [string]$_.DisplayName
      id = $_.Id.ToString()
      gpoStatus = [string]$_.GpoStatus
    }
  })
  $res.sample_gpos = @($res.enumerated_gpos | ForEach-Object { $_.displayName } | Select-Object -First 20)
} catch {
  if ($res.status -eq "ok") { $res.status = "partial" }
  $res.gpo_error = $_.Exception.Message
}

try {
  Import-Module ActiveDirectory -ErrorAction Stop
  $usr = @(Get-ADUser -Filter * -Properties SamAccountName, Enabled -ResultSetSize $MaxUserQuery)
  $res.users_count = $usr.Count
  if ($res.users_count -ge $MaxUserQuery) { $res.users_truncated = $true }
  if ($res.users_count -gt $MaxUserList) { $res.users_truncated = $true }
  $uTake = $usr | Select-Object -First $MaxUserList
  $res.enumerated_users = @($uTake | ForEach-Object {
    [ordered]@{
      samAccountName = [string]$_.SamAccountName
      enabled = [bool]$_.Enabled
    }
  })
} catch {
  if ($res.status -eq "ok") { $res.status = "partial" }
  $res.users_error = $_.Exception.Message
}

try {
  Import-Module ActiveDirectory -ErrorAction Stop
  $links = Get-ADObject -LDAPFilter "(objectCategory=organizationalUnit)" `
    -Properties gPLink, distinguishedName -ResultSetSize 800 |
    Where-Object { $_.gPLink } |
    Select-Object -First $MaxGpoLinkOu distinguishedName, gPLink
  $res.gpo_links_sample = @($links | ForEach-Object {
    $gp = [string]$_.gPLink
    if ($gp.Length -gt 500) { $gp = $gp.Substring(0, 500) + "..." }
    [ordered]@{ ou = [string]$_.distinguishedName; gPLink_excerpt = $gp }
  })
} catch {
  $res.gpo_links_error = $_.Exception.Message
}

if ($res.status -eq "partial" -and $res.ous_count -eq 0 -and $res.gpo_count -eq 0 -and $res.users_count -eq 0) {
  $res.status = "error"
}

$res | ConvertTo-Json -Depth 10 -Compress
"""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                ps_script,
            ],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return {
            "status": "error",
            "message": f"Collecte AD PowerShell indisponible: {e}",
        }

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return {
            "status": "error",
            "message": "Collecte AD vide (aucune sortie PowerShell).",
            "stderr": (proc.stderr or "")[:1200],
        }

    try:
        # Le script PowerShell se termine par ConvertTo-Json (une ligne ou peu).
        data = json.loads(stdout)
        if isinstance(data, dict):
            data.setdefault("status", "ok")
            return data
    except json.JSONDecodeError:
        pass
    return {
        "status": "error",
        "message": "Sortie PowerShell non JSON.",
        "stdout_excerpt": stdout[:1200],
        "stderr_excerpt": (proc.stderr or "")[:1200],
    }


def _run_ldapsearch(
    *,
    base: str,
    ldap_filter: str,
    attrs: list[str],
    timeout_sec: int,
    scope: str = "sub",
) -> tuple[str, str, int]:
    """
    Exécute la CLI « ldapsearch » et retourne (stdout, stderr, code retour).

    Sert sur Linux/macOS quand il n’y a pas les cmdlets Active Directory.
    Variables d’environnement optionnelles :
      SOC_AD_SERVER, SOC_AD_BIND_DN, SOC_AD_BIND_PASSWORD — voir doc projet.
    """
    server = os.environ.get("SOC_AD_SERVER", "").strip()
    bind_dn = os.environ.get("SOC_AD_BIND_DN", "").strip()
    bind_pw = os.environ.get("SOC_AD_BIND_PASSWORD", "")

    cmd = ["ldapsearch", "-LLL", "-x"]
    if server:
        cmd.extend(["-H", server])
    if bind_dn:
        cmd.extend(["-D", bind_dn])
        if bind_pw:
            cmd.extend(["-w", bind_pw])
    cmd.extend(["-s", scope, "-b", base, ldap_filter])
    cmd.extend(attrs)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return "", str(e), 127
    return proc.stdout or "", proc.stderr or "", int(proc.returncode)


def _collect_linux(timeout_sec: int) -> dict[str, Any]:
    """
    Même objectif que _collect_windows, mais uniquement avec ldapsearch.

    Étapes : rootDSE → base DN → OU → conteneur CN=Policies (GPO) → utilisateurs
    person → OUs avec gPLink. Nécessite souvent SOC_AD_* pour joindre le LDAP.
    """
    # 1) Lire le rootDSE pour obtenir le naming context du domaine (base DN).
    out_root, err_root, rc_root = _run_ldapsearch(
        base="",
        scope="base",
        ldap_filter="(objectClass=*)",
        attrs=["defaultNamingContext", "rootDomainNamingContext"],
        timeout_sec=timeout_sec,
    )
    if rc_root != 0:
        return {
            "status": "error",
            "message": "Collecte AD Linux indisponible (ldapsearch rootDSE).",
            "details": (err_root or out_root)[:1200],
        }

    base_dn = os.environ.get("SOC_AD_BASE_DN", "").strip()
    if not base_dn:
        candidates = _extract_ldap_values(out_root, "defaultNamingContext")
        if not candidates:
            candidates = _extract_ldap_values(out_root, "rootDomainNamingContext")
        base_dn = candidates[0] if candidates else ""
    if not base_dn:
        return {
            "status": "error",
            "message": "Base DN introuvable (definir SOC_AD_BASE_DN).",
            "rootdse_excerpt": out_root[:1200],
        }

    ous_out, ous_err, ous_rc = _run_ldapsearch(
        base=base_dn,
        ldap_filter="(objectClass=organizationalUnit)",
        attrs=["distinguishedName"],
        timeout_sec=timeout_sec,
    )
    gpo_base = f"CN=Policies,CN=System,{base_dn}"
    gpo_out, gpo_err, gpo_rc = _run_ldapsearch(
        base=gpo_base,
        ldap_filter="(objectClass=groupPolicyContainer)",
        attrs=["displayName", "distinguishedName"],
        timeout_sec=timeout_sec,
    )

    all_ous = _extract_ldap_values(ous_out, "distinguishedName")
    # 2) GPO : objets groupPolicyContainer sous CN=Policies,CN=System,<base>.
    gpo_entries = _ldif_entries(gpo_out)
    enumerated_gpos = []
    for ent in gpo_entries:
        dn = _ldif_first_attr(ent, "distinguishedName")
        disp = _ldif_first_attr(ent, "displayName") or dn
        if disp:
            enumerated_gpos.append({"displayName": disp, "id": "", "gpoStatus": ""})
        if len(enumerated_gpos) >= 2000:
            break
    gpo_trunc = len(gpo_entries) > 2000
    gpo_count = len(gpo_entries)

    # 3) Comptes utilisateur « person » (exclut en principe les comptes machine).
    users_out, users_err, users_rc = _run_ldapsearch(
        base=base_dn,
        ldap_filter="(&(objectClass=user)(objectCategory=person))",
        attrs=["sAMAccountName", "userAccountControl"],
        timeout_sec=timeout_sec,
    )
    user_entries = _ldif_entries(users_out)
    enumerated_users: list[dict[str, Any]] = []
    for ent in user_entries[:2000]:
        sam = _ldif_first_attr(ent, "sAMAccountName")
        if not sam:
            continue
        uac_raw = _ldif_first_attr(ent, "userAccountControl")
        try:
            uac = int(uac_raw)
            # Bit 0x2 = ACCOUNTDISABLE dans userAccountControl.
            enabled = (uac & 2) == 0
        except ValueError:
            enabled = True
        enumerated_users.append({"samAccountName": sam, "enabled": enabled})
    users_truncated = len(user_entries) > 2000
    users_count = len(user_entries)

    # 4) Où les GPO sont liées : attribut multi-valeur gPLink sur les OU.
    link_out, link_err, link_rc = _run_ldapsearch(
        base=base_dn,
        ldap_filter="(&(objectCategory=organizationalUnit)(gPLink=*))",
        attrs=["distinguishedName", "gPLink"],
        timeout_sec=timeout_sec,
    )
    gpo_links_sample: list[dict[str, str]] = []
    for ent in _ldif_entries(link_out)[:40]:
        ou_dn = _ldif_first_attr(ent, "distinguishedName")
        gp = _ldif_first_attr(ent, "gPLink")
        if gp and len(gp) > 500:
            gp = gp[:500] + "..."
        if ou_dn:
            gpo_links_sample.append({"ou": ou_dn, "gPLink_excerpt": gp})

    # ok = tout a réussi ; partial = au moins une requête a échoué ; error = tout a échoué.
    status = "ok"
    if ous_rc != 0 or gpo_rc != 0 or users_rc != 0:
        status = "partial"
    if ous_rc != 0 and gpo_rc != 0 and users_rc != 0:
        status = "error"

    domain = ".".join(re.findall(r"DC=([^,]+)", base_dn, flags=re.I)).lower()
    result: dict[str, Any] = {
        "status": status,
        "domain": domain,
        "forest": "",
        "machine": socket.gethostname(),
        "base_dn": base_dn,
        "ous_count": len(all_ous),
        "gpo_count": gpo_count,
        "enumerated_ous": list(all_ous),
        "sample_ous": all_ous[:20],
        "sample_gpos": [g["displayName"] for g in enumerated_gpos[:20]],
        "enumerated_gpos": enumerated_gpos,
        "gpo_enumeration_truncated": gpo_trunc,
        "users_count": users_count,
        "enumerated_users": enumerated_users,
        "users_truncated": users_truncated,
        "gpo_links_sample": gpo_links_sample,
    }
    if ous_rc != 0:
        result["ad_error"] = (ous_err or ous_out)[:800]
    if gpo_rc != 0:
        result["gpo_error"] = (gpo_err or gpo_out)[:800]
    if users_rc != 0:
        result["users_error"] = (users_err or users_out)[:800]
    if link_rc != 0 and link_out.strip() == "":
        result["gpo_links_error"] = (link_err or "")[:800]
    server = os.environ.get("SOC_AD_SERVER", "").strip()
    if server:
        result["server"] = server
    return result


def collect_ad_inventory(timeout_sec: int = 120) -> dict[str, Any]:
    """
    Point d’entrée public : inventaire AD pour enrichir le rapport JSON.

    Appelée depuis ``run_network_audit`` uniquement pour le profil SOC complet.
    Branche selon l’OS : Windows → PowerShell AD / GroupPolicy ; sinon ldapsearch.
    """
    system = platform.system().lower()
    if system == "windows":
        return _collect_windows(timeout_sec)
    if system in ("linux", "darwin"):
        return _collect_linux(timeout_sec)
    return {
        "status": "unsupported_platform",
        "message": "Collecte AD avancee non supportee sur cette plateforme.",
    }
