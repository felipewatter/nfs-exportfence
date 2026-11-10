"""CLI with fail-closed errors and explicit exit codes."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
from .engine import scan, compare, explain
from .model import ExportError
from .parser import read_exports
from .policy import load_policy
from .report import render, to_sarif

SEVERITY = {"none": 99, "critical": 4, "high": 3, "medium": 2, "low": 1}


def _add_sources(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--exports", action="append", required=True, metavar="ARQUIVO", help="Cópia de /etc/exports, repetível")
    parser.add_argument("--policy", help="Contrato JSON estrito v1; ausente usa política conservadora padrão")


def _output(text: str, destination: str) -> None:
    if destination == "-":
        sys.stdout.write(text)
    else:
        path = Path(destination)
        if path.exists() and path.is_symlink():
            raise ExportError("recusado sobrescrever link simbólico de saída")
        path.write_text(text, encoding="utf-8", newline="\n")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="nfs-exportfence", description="Gate offline de segurança de /etc/exports (sem rede, sem comandos NFS)")
    sub = ap.add_subparsers(dest="action", required=True)
    s = sub.add_parser("scan", help="Regras determinísticas e inventário opcional")
    _add_sources(s)
    s.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    s.add_argument("--output", default="-", help="Destino do relatório, - para stdout")
    s.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low"), default="high")
    s.add_argument("--inventory", action="store_true", help="Inclui inventário JSON de regras com opções efetivas")
    c = sub.add_parser("compare", help="Compara achados antes/depois (sem falsos diff de horários)")
    c.add_argument("--baseline", required=True)
    c.add_argument("--proposed", required=True)
    c.add_argument("--policy")
    c.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    c.add_argument("--output", default="-")
    c.add_argument("--fail-on-new", choices=("none", "critical", "high", "medium", "low"), default="high")
    e = sub.add_parser("explain", help="Explica seletor vencedor para par caminho/cliente no modelo")
    _add_sources(e)
    e.add_argument("--path", required=True)
    e.add_argument("--client", required=True, help="IP ou nome literal (sem resolução DNS)")
    e.add_argument("--hostname", help="Hostname fornecido manualmente para cliente IP")
    e.add_argument("--output", default="-")
    return ap


def _threshold(findings, level: str) -> bool:
    return any(SEVERITY[f.severity] >= SEVERITY[level] for f in findings)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        policy = load_policy(args.policy)
        if args.action == "scan":
            exports = read_exports(args.exports)
            findings = scan(exports, policy)
            if args.inventory:
                if args.format != "json": raise ExportError("--inventory exige --format json")
                data = {"schema_version": 1, "inventory": [e.data() for e in exports], "findings": [f.data() for f in findings], "total": len(findings)}
                content = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            else:
                content = render(findings, args.format)
            _output(content, args.output)
            return 1 if _threshold(findings, args.fail_on) else 0
        if args.action == "compare":
            base = scan(read_exports([args.baseline]), policy)
            next_ = scan(read_exports([args.proposed]), policy)
            diff = compare(base, next_)
            if args.format == "sarif":
                introduced = {f["fingerprint"] for f in diff["introduced"]}
                content = json.dumps(to_sarif([f for f in next_ if f.fingerprint in introduced]), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            elif args.format == "json":
                content = json.dumps({"schema_version": 1, **diff, "counts": {k: len(v) for k, v in diff.items()}}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
            else:
                content = "\n".join(f"{key}: {len(value)}" for key, value in diff.items()) + "\n"
            _output(content, args.output)
            if args.fail_on_new == "none": return 0
            return 1 if any(SEVERITY[f["severity"]] >= SEVERITY[args.fail_on_new] for f in diff["introduced"]) else 0
        if args.action == "explain":
            result = explain(read_exports(args.exports), args.path, args.client, args.hostname)
            _output(json.dumps(result, indent=2, ensure_ascii=False, sort_keys=True) + "\n", args.output)
            return 3 if result["decision"] == "indeterminate" else 0
    except ExportError as exc:
        print(f"ERRO (entrada não verificada): {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"ERRO de E/S: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
