"""Immutable, portable audit records (no filesystem or network side effects)."""
from __future__ import annotations
from dataclasses import asdict, dataclass
import hashlib
import ipaddress


@dataclass(frozen=True)
class Export:
    path: str
    client: str
    options: tuple[str, ...]
    source: str
    line: int
    ordinal: int

    @property
    def client_type(self) -> str:
        if self.client == "*":
            return "anonymous"
        if self.client.startswith("@"):
            return "netgroup"
        if any(ch in self.client for ch in "*?["):
            return "wildcard"
        try:
            ipaddress.ip_network(self.client, strict=False)
            return "network" if "/" in self.client else "host"
        except ValueError:
            return "host"

    @property
    def flags(self) -> dict[str, object]:
        result: dict[str, object] = {
            "writable": False, "root_squash": True, "all_squash": False,
            "secure_port": True, "async": False, "crossmnt": False,
            "insecure_locks": False, "sec": ("sys",),
            "xprtsec": ("none", "tls", "mtls"),
        }
        for opt in self.options:
            if opt == "rw": result["writable"] = True
            elif opt == "ro": result["writable"] = False
            elif opt == "no_root_squash": result["root_squash"] = False
            elif opt == "root_squash": result["root_squash"] = True
            elif opt == "all_squash": result["all_squash"] = True
            elif opt == "no_all_squash": result["all_squash"] = False
            elif opt == "insecure": result["secure_port"] = False
            elif opt == "secure": result["secure_port"] = True
            elif opt == "async": result["async"] = True
            elif opt == "sync": result["async"] = False
            elif opt == "crossmnt": result["crossmnt"] = True
            elif opt == "nocrossmnt": result["crossmnt"] = False
            elif opt in ("insecure_locks", "no_auth_nlm"): result["insecure_locks"] = True
            elif opt in ("secure_locks", "auth_nlm"): result["insecure_locks"] = False
            elif opt.startswith("sec="): result["sec"] = tuple(opt[4:].split(":"))
            elif opt.startswith("xprtsec="): result["xprtsec"] = tuple(opt[8:].split(":"))
        return result

    def data(self) -> dict:
        return {**asdict(self), "options": list(self.options), "client_type": self.client_type, "effective": self.flags}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    client: str
    source: str
    line: int
    message: str
    remediation: str

    @property
    def fingerprint(self) -> str:
        key = "\0".join((self.rule_id, self.path, self.client))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]

    def data(self) -> dict:
        return {**asdict(self), "fingerprint": self.fingerprint}


class ExportError(ValueError):
    """Invalid input; do not silently ignore unsupported access semantics."""
