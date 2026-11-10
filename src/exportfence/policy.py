"""Separate, non-executable security contract for exports(5)."""
from __future__ import annotations
import ipaddress
import json
import posixpath
from pathlib import Path
from .model import ExportError

DEFAULT = {
    "schema_version": 1,
    "sensitive_paths": ["/srv/critical"],
    "approved_rw_paths": [],
    "allowed_client_networks": [],
    "block_anonymous": True,
    "minimum_ipv4_prefix": 24,
    "minimum_ipv6_prefix": 64,
    "require_krb5p_for_sensitive": True,
    "require_mtls_for_sensitive": False,
}


def load_policy(path: str | None) -> dict:
    if path is None:
        return DEFAULT.copy()
    p = Path(path)
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > 200_000:
            raise ExportError("política deve ser arquivo regular até 200 KB (sem symlink)")
        cfg = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeError) as exc:
        raise ExportError(f"política inválida: {exc}") from exc
    if not isinstance(cfg, dict) or set(cfg) != set(DEFAULT):
        raise ExportError("política deve conter exatamente as chaves do schema v1")
    if type(cfg["schema_version"]) is not int or cfg["schema_version"] != 1:
        raise ExportError("schema_version da política deve ser 1")
    for key in ("sensitive_paths", "approved_rw_paths"):
        val = cfg[key]
        if not isinstance(val, list) or len(val) > 500 or any(not isinstance(x, str) or not x.startswith("/") or posixpath.normpath(x) != x for x in val):
            raise ExportError(f"política: {key} exige lista de caminhos absolutos")
    nets = cfg["allowed_client_networks"]
    if not isinstance(nets, list) or len(nets) > 500 or any(not isinstance(x, str) for x in nets):
        raise ExportError("política: allowed_client_networks exige lista de CIDRs")
    for net in nets:
        try: ipaddress.ip_network(net, strict=False)
        except ValueError as exc: raise ExportError(f"CIDR inválido: {net}") from exc
    for key in ("block_anonymous", "require_krb5p_for_sensitive", "require_mtls_for_sensitive"):
        if type(cfg[key]) is not bool:
            raise ExportError(f"política: {key} exige booleano")
    for key, cap in (("minimum_ipv4_prefix", 32), ("minimum_ipv6_prefix", 128)):
        if type(cfg[key]) is not int or not 0 <= cfg[key] <= cap:
            raise ExportError(f"política: {key} fora do intervalo")
    return cfg


def beneath(path: str, prefix: str) -> bool:
    """Directory boundaries: /srv/a never matches /srv/alpha."""
    trimmed = prefix.rstrip("/") or "/"
    return trimmed == "/" or path == trimmed or path.startswith(trimmed + "/")
