"""Fail-closed parser for a documented subset of Linux exports(5)."""
from __future__ import annotations
import ipaddress
from pathlib import Path
import posixpath
import re
import shlex
import stat
from .model import Export, ExportError

MAX_BYTES = 2_000_000
MAX_ENTRIES = 20_000
CLIENT_RE = re.compile(r"^([^()\s]+)(?:\(([^()]*)\))?$")
ALLOWED_OPTIONS = frozenset({
    "ro", "rw", "root_squash", "no_root_squash", "all_squash", "no_all_squash",
    "secure", "insecure", "sync", "async", "crossmnt", "nocrossmnt",
    "no_subtree_check", "subtree_check", "wdelay", "no_wdelay", "hide", "nohide",
    "insecure_locks", "secure_locks", "no_auth_nlm", "auth_nlm", "no_acl",
    "acl", "noaccess",
})
KEY_OPTIONS = frozenset({"sec", "xprtsec", "anonuid", "anongid", "fsid", "mountpoint", "mp", "refer", "replicas", "fsloc", "uuid"})


def _validate_options(options: tuple[str, ...], context: str) -> None:
    # Refuse conflicting security flags instead of guessing which option wins.
    conflicting_pairs = (
        ("ro", "rw"), ("root_squash", "no_root_squash"),
        ("all_squash", "no_all_squash"), ("sync", "async"),
        ("secure", "insecure"), ("crossmnt", "nocrossmnt"),
        ("insecure_locks", "secure_locks"), ("no_auth_nlm", "auth_nlm"),
    )
    for a, b in conflicting_pairs:
        if a in options and b in options:
            raise ExportError(f"{context}: opções conflitantes: {a} e {b}")
    security_flavors = 0
    for option in options:
        key, eq, val = option.partition("=")
        if key == "sec": security_flavors += 1
        if not option or (key not in ALLOWED_OPTIONS and key not in KEY_OPTIONS):
            raise ExportError(f"{context}: opção desconhecida ou não suportada: {option!r}")
        if eq and key not in KEY_OPTIONS:
            raise ExportError(f"{context}: argumento inesperado: {option!r}")
        if key in KEY_OPTIONS and not eq:
            if key not in ("fsid", "mountpoint", "mp"):
                raise ExportError(f"{context}: opção exige valor: {option!r}")
        if eq and not val:
            raise ExportError(f"{context}: opção sem valor: {option!r}")
        if key in ("sec", "xprtsec"):
            valid = {"sys", "krb5", "krb5i", "krb5p"} if key == "sec" else {"none", "tls", "mtls"}
            if not eq or not set(val.split(":")) <= valid or len(val.split(":")) != len(set(val.split(":"))):
                raise ExportError(f"{context}: lista {key} inválida")
        if key in ("anonuid", "anongid") and (not val.isascii() or not val.isdecimal() or int(val) > 2**32 - 1):
            raise ExportError(f"{context}: UID/GID inválido")
    if security_flavors > 1:
        raise ExportError(f"{context}: sec= repetido exige semântica por-flavor; não suportado com segurança")


def _logical_lines(text: str):
    buffer = ""
    start = 1
    for number, line in enumerate(text.splitlines(), 1):
        if not buffer:
            start = number
        stripped = line.rstrip()
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buffer += stripped[:-1] + " "
        else:
            yield start, buffer + line
            buffer = ""
    if buffer:
        raise ExportError(f"linha {start}: continuação de linha incompleta")


def parse_text(text: str, source: str = "<memory>") -> list[Export]:
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ExportError(f"{source}: conteúdo excede {MAX_BYTES} bytes")
    result: list[Export] = []
    for line, raw in _logical_lines(text):
        where = f"{source}:{line}"
        if re.search(r"\\[0-7]{3}", raw):
            raise ExportError(f"{where}: escapes octais não suportados; use caminho entre aspas")
        try:
            lex = shlex.shlex(raw, posix=True)
            lex.whitespace_split = True
            lex.commenters = "#"
            tokens = list(lex)
        except ValueError as exc:
            raise ExportError(f"{where}: aspas ou escapes inválidos") from exc
        if not tokens:
            continue
        path = tokens[0]
        if not path.startswith("/") or posixpath.normpath(path) != path or "\x00" in path or len(path) > 4096:
            raise ExportError(f"{where}: caminho exportado inválido (deve ser absoluto)")
        if len(tokens) < 2:
            raise ExportError(f"{where}: exportação sem cliente")
        current_defaults: tuple[str, ...] = ()
        num = 0
        for token in tokens[1:]:
            if token.startswith("-"):
                current_defaults = tuple(x.strip() for x in token[1:].split(","))
                _validate_options(current_defaults, where)
                continue
            match = CLIENT_RE.fullmatch(token)
            if match is None:
                raise ExportError(f"{where}: declaração cliente(opções) inválida: {token!r}")
            client, opts = match.groups()
            if client.startswith("-") or (client.startswith("@") and len(client) == 1):
                raise ExportError(f"{where}: cliente inválido: {client!r}")
            if "/" in client:
                try:
                    ipaddress.ip_network(client, strict=False)
                except ValueError as exc:
                    raise ExportError(f"{where}: rede do cliente inválida: {client!r}") from exc
            if client.startswith("["):
                raise ExportError(f"{where}: hostname iniciando em '[' não suportado")
            if opts is not None and current_defaults:
                # Kernel semantics are not a simple concatenation across defaults.
                # The explicit client options replace the line's default set.
                options = tuple(x.strip() for x in opts.split(","))
            else:
                options = tuple(x.strip() for x in opts.split(",")) if opts is not None else current_defaults
            _validate_options(options, where)
            result.append(Export(path, client, options, source, line, num))
            num += 1
            if len(result) > MAX_ENTRIES:
                raise ExportError("muitas regras de exportação")
    return result


def read_exports(paths: list[str]) -> list[Export]:
    if not paths:
        raise ExportError("é necessário informar ao menos um --exports")
    all_records: list[Export] = []
    for name in paths:
        file = Path(name)
        try:
            mode = file.lstat().st_mode
            if not stat.S_ISREG(mode):
                raise ExportError(f"{name}: somente arquivos regulares são aceitos (sem symlinks)")
            if file.stat().st_size > MAX_BYTES:
                raise ExportError(f"{name}: arquivo acima do limite")
            content = file.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            raise ExportError(f"{name}: arquivo inacessível ou texto inválido: {exc}") from exc
        all_records.extend(parse_text(content, source=str(file)))
        if len(all_records) > MAX_ENTRIES:
            raise ExportError("muitas regras de exportação")
    return all_records
