"""Deterministic NFS export policy rules, precedence and drift analysis."""
from __future__ import annotations
from collections import Counter
import fnmatch
import ipaddress
from .model import Export, Finding
from .policy import beneath

RULES = {
    "NFS001": ("critical", "Não permitir no_root_squash salvo exceção controlada"),
    "NFS002": ("high", "Restringir clientes anônimos ou grandes redes com escrita"),
    "NFS003": ("medium", "Remover insecure para exigir porta de origem privilegiada"),
    "NFS004": ("medium", "Preferir sync para confirmar gravações persistentes"),
    "NFS005": ("high", "Exigir sec=krb5p nos caminhos sensíveis"),
    "NFS006": ("high", "Exigir xprtsec=mtls nos caminhos sensíveis quando aplicável"),
    "NFS007": ("medium", "Reduzir o tamanho da rede autorizada"),
    "NFS008": ("high", "Remover o curinga de cliente ou alterar a política aprovada"),
    "NFS009": ("high", "Limitar o CIDR aos blocos permitidos no contrato"),
    "NFS010": ("high", "Adicionar o caminho à lista de escrita aprovada ou remover rw"),
    "NFS011": ("medium", "Rever exposição implícita de mounts com crossmnt"),
    "NFS012": ("high", "Exigir verificação de credenciais de lock NLM"),
    "NFS013": ("medium", "Substituir hostnames com curingas por clientes explícitos"),
    "NFS014": ("high", "Não publicar a raiz do servidor para clientes amplos"),
    "NFS015": ("medium", "Revisar ou modelar explicitamente netgroups, sem inferir membros"),
    "NFS016": ("medium", "Aprovar hostname por controle externo; verificação DNS não é realizada"),
    "NFS017": ("medium", "Evitar definições do mesmo ponto em múltiplas linhas; validar com exportfs"),
    "NFS018": ("high", "Evitar exposição NFS sem restrição explícita de transporte, quando exigido"),
}


def _make(rule: str, export: Export, msg: str) -> Finding:
    level, remedy = RULES[rule]
    return Finding(rule, level, export.path, export.client, export.source, export.line, msg, remedy)


def scan(exports: list[Export], policy: dict) -> list[Finding]:
    findings: list[Finding] = []
    distinct = {(e.path, e.source, e.line) for e in exports}
    multilin = Counter(p for p, _, _ in distinct)
    networks = [ipaddress.ip_network(s, strict=False) for s in policy["allowed_client_networks"]]
    for exp in exports:
        f = exp.flags
        sensitive = any(beneath(exp.path, p) for p in policy["sensitive_paths"])
        writable = bool(f["writable"])
        if f["root_squash"] is False:
            findings.append(_make("NFS001", exp, "Mapeamento de root remoto não é reduzido (no_root_squash)"))
        if exp.client == "*" and writable:
            findings.append(_make("NFS002", exp, "Exportação global com permissão de escrita"))
        if f["secure_port"] is False:
            findings.append(_make("NFS003", exp, "Permite requisições de portas não privilegiadas"))
        if writable and f["async"]:
            findings.append(_make("NFS004", exp, "Escritas podem receber confirmação antes da persistência"))
        if sensitive and policy["require_krb5p_for_sensitive"] and set(f["sec"]) != {"krb5p"}:
            findings.append(_make("NFS005", exp, "Exportação sensível sem sec=krb5p"))
        if sensitive and policy["require_mtls_for_sensitive"] and set(f["xprtsec"]) != {"mtls"}:
            findings.append(_make("NFS006", exp, "Exportação sensível sem xprtsec=mtls"))
        if exp.client_type == "network":
            net = ipaddress.ip_network(exp.client, strict=False)
            minimum = policy["minimum_ipv4_prefix"] if net.version == 4 else policy["minimum_ipv6_prefix"]
            if net.prefixlen < minimum:
                findings.append(_make("NFS007", exp, f"Bloco {exp.client} é mais amplo que /{minimum}"))
            if networks and not any(net.version == n.version and net.subnet_of(n) for n in networks):
                findings.append(_make("NFS009", exp, f"Rede {exp.client} excede blocos permitidos"))
        elif exp.client_type == "host" and networks:
            try:
                ip = ipaddress.ip_address(exp.client)
                if not any(ip in n for n in networks):
                    findings.append(_make("NFS009", exp, f"IP {exp.client} fora da lista permitida"))
            except ValueError:
                findings.append(_make("NFS009", exp, "Hostname não pode ser provado restrito aos CIDRs autorizados"))
                findings.append(_make("NFS016", exp, "Hostname não pode ser validado contra CIDR sem resolver DNS"))
        elif exp.client_type in ("wildcard", "netgroup", "anonymous") and networks:
            findings.append(_make("NFS009", exp, "Seletor não-IP não pode ser provado restrito aos CIDRs autorizados"))
        if exp.client == "*" and policy["block_anonymous"]:
            findings.append(_make("NFS008", exp, "Cliente anônimo '*' não aprovado"))
        if writable and not any(beneath(exp.path, p) for p in policy["approved_rw_paths"]):
            findings.append(_make("NFS010", exp, "Escrita não aprovada para este caminho no contrato"))
        if f["crossmnt"]:
            findings.append(_make("NFS011", exp, "crossmnt pode exportar implicitamente montagens subordinadas"))
        if f["insecure_locks"]:
            findings.append(_make("NFS012", exp, "Desabilita autenticação de locks NLM"))
        if exp.client_type == "wildcard":
            findings.append(_make("NFS013", exp, "Hostname com curinga amplia alcance de clientes"))
        if exp.path == "/" and exp.client_type in ("anonymous", "wildcard", "network", "netgroup"):
            findings.append(_make("NFS014", exp, "Diretório raiz exportado a seletor amplo"))
        if exp.client_type == "netgroup":
            findings.append(_make("NFS015", exp, "Não é possível resolver membros de netgroup offline"))
        if multilin[exp.path] > 1:
            findings.append(_make("NFS017", exp, "Mesma exportação consta em linhas diferentes; prioridade não modelada"))
        if sensitive and "sys" in f["sec"] and "none" in f["xprtsec"]:
            findings.append(_make("NFS018", exp, "Exportação sensível também aceita transporte sem TLS"))
    return sorted(findings, key=lambda x: (x.rule_id, x.path, x.client, x.source, x.line))


def _selector_matches(exp: Export, client: str, hostname: str | None) -> bool | None:
    kind = exp.client_type
    target = exp.client.lower()
    if kind == "anonymous": return True
    if kind == "netgroup": return None  # NIS group membership is outside the snapshot
    try: ip = ipaddress.ip_address(client)
    except ValueError: ip = None
    if kind == "network":
        if ip is None: return None
        network = ipaddress.ip_network(exp.client, strict=False)
        return ip.version == network.version and ip in network
    if kind == "host":
        try:
            target_ip = ipaddress.ip_address(exp.client)
            return ip is not None and ip == target_ip
        except ValueError:
            if hostname is not None: return hostname.lower().rstrip(".") == target.rstrip(".")
            return client.lower().rstrip(".") == target.rstrip(".") if ip is None else None
    if hostname is not None: return fnmatch.fnmatchcase(hostname.lower(), target)
    return fnmatch.fnmatchcase(client.lower(), target) if ip is None else None


ORDER = {"host": 0, "network": 1, "wildcard": 2, "netgroup": 3, "anonymous": 4}


def explain(exports: list[Export], path: str, client: str, hostname: str | None = None) -> dict:
    """Conservative selector matching. Does not model DNS, NIS or kernel mount state."""
    rows = [e for e in exports if e.path == path]
    if not rows:
        return {"decision": "denied-in-model", "reason": "Exportação ausente do snapshot", "path": path, "client": client}
    lines = {(e.source, e.line) for e in rows}
    if len(lines) > 1:
        return {"decision": "indeterminate", "reason": "Caminho repetido em linhas distintas", "path": path, "client": client}
    sorted_rows = sorted(rows, key=lambda e: (ORDER[e.client_type], e.ordinal))
    for e in sorted_rows:
        match = _selector_matches(e, client, hostname)
        if match is None:
            return {"decision": "indeterminate", "reason": f"Seletor {e.client!r} não resolvido sem DNS/NIS", "path": path, "client": client}
        if match:
            return {
                "decision": "allowed-in-model", "path": path, "client": client,
                "matched_selector": e.client, "selector_type": e.client_type,
                "effective": e.flags, "source": e.source, "line": e.line,
                "reason": "Primeiro seletor correspondente por classe de precedência exports(5)",
            }
    return {"decision": "denied-in-model", "reason": "Nenhum cliente correspondente no snapshot", "path": path, "client": client}


def compare(base: list[Finding], proposed: list[Finding]) -> dict:
    """Fingerprint is rule+export+selector; detect introduced/fixed/still present."""
    a = {f.fingerprint: f for f in base}
    b = {f.fingerprint: f for f in proposed}
    return {
        "introduced": [b[k].data() for k in sorted(b.keys() - a.keys())],
        "resolved": [a[k].data() for k in sorted(a.keys() - b.keys())],
        "persistent": [b[k].data() for k in sorted(a.keys() & b.keys())],
    }
