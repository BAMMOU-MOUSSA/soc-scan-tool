"""Export des lignes de scan (liste de dicts) en fichier Excel .xlsx."""

from __future__ import annotations

from io import BytesIO

from openpyxl import Workbook
from openpyxl.utils import get_column_letter


def hosts_to_xlsx_bytes(hosts: list[dict]) -> bytes:
    """Construit un classeur Excel (une feuille « Scan ») à partir des hôtes."""
    wb = Workbook()
    ws = wb.active
    ws.title = "Scan"

    if not hosts:
        bio = BytesIO()
        wb.save(bio)
        return bio.getvalue()

    keys = list(hosts[0].keys())
    ws.append(keys)
    for row in hosts:
        ws.append([row.get(k, "") for k in keys])

    for i, _ in enumerate(keys, start=1):
        ws.column_dimensions[get_column_letter(i)].width = 18

    bio = BytesIO()
    wb.save(bio)
    return bio.getvalue()
