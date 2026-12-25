"""Verifica a vigência de certificados sem divulgar a identidade das fontes."""

import argparse
import json
import logging
import os
import re
import stat
import sys
import warnings
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from .core import MAX_BYTES, InputError, decode, evaluate
from .sources import acm_certificate, verified_tls

MAX_ENTRIES = 256
MAX_FILES = 64
MAX_TOTAL_BYTES = 16 * 1024 * 1024
_KINDS = {
    ".pem": "pem", ".der": "der", ".cer": "x509", ".crt": "x509",
    ".p7b": "pkcs7", ".p7c": "pkcs7", ".pkcs7": "pkcs7",
    ".p12": "pkcs12", ".pfx": "pkcs12", ".pkcs12": "pkcs12",
}
_FORMATS = ("text", "json", "prometheus")
_EXIT = {"ok": 0, "warning": 1, "critical": 2, "error": 3}
_LABEL = {"ok": "regular", "warning": "alerta", "critical": "crítico", "error": "erro"}
_REASON = {
    "valid": "dentro da validade", "expiring": "perto do vencimento",
    "expired": "vencido", "not_yet_valid": "ainda não está válido",
    "demo_match": "resultado esperado confirmado",
}
# Apenas códigos deste vocabulário podem sair na resposta, inclusive em caso de exceção.
_ERRORS = {
    "invalid_arguments": "argumentos inválidos; consulte --help",
    "invalid_thresholds": "os dias devem respeitar 0 <= crítico < alerta <= 3650",
    "invalid_password_env": "nome de variável de ambiente inválido",
    "password_env_missing": "a variável de ambiente indicada não está definida",
    "invalid_path": "informe um caminho local",
    "unsupported_extension": "extensão não aceita",
    "symlink": "links simbólicos e pontos de redirecionamento não são aceitos",
    "special_file": "o item não é um arquivo regular",
    "file_changed": "o item mudou durante a verificação",
    "read_failed": "não foi possível ler a entrada",
    "too_many_entries": "o diretório excede o limite de entradas",
    "too_many_files": "o diretório excede o limite de arquivos",
    "total_too_large": "a leitura excede o limite total de bytes",
    "input_too_large": "a entrada excede o limite de bytes por arquivo",
    "empty_input": "arquivo vazio",
    "no_certificates": "nenhum certificado encontrado",
    "invalid_encoding": "codificação inválida",
    "invalid_pem": "conteúdo PEM inválido",
    "invalid_container": "não foi possível decodificar o contêiner",
    "missing_key_or_certificate": "o contêiner não tem chave e certificado associados",
    "key_mismatch": "a chave e o certificado não correspondem",
    "too_many_certificates": "o contêiner excede o limite de certificados",
    "invalid_tls_host": "destino TLS inválido",
    "invalid_tls_port": "a porta deve estar entre 1 e 65535",
    "invalid_ca_file": "arquivo de autoridades certificadoras inválido",
    "tls_trust_setup_failed": "não foi possível carregar as autoridades certificadoras",
    "tls_connection_failed": "não foi possível conectar ao destino TLS",
    "tls_error": "falha na negociação ou na verificação TLS",
    "tls_missing_certificate": "o destino não apresentou certificado",
    "invalid_acm_arn": "identificador ACM inválido",
    "invalid_aws_profile": "perfil inválido",
    "aws_sdk_unavailable": "a biblioteca de acesso ao ACM está indisponível",
    "aws_identity_failed": "não foi possível confirmar a identidade do perfil",
    "aws_account_mismatch": "a conta do perfil não corresponde à do certificado",
    "acm_get_failed": "não foi possível obter o certificado no ACM",
    "invalid_acm_response": "resposta inválida do ACM",
    "demo_unavailable": "a demonstração está indisponível",
    "demo_invalid": "a demonstração não retornou verificações válidas",
    "demo_mismatch": "o resultado da demonstração diverge do esperado",
    "version_unavailable": "a versão do pacote está indisponível",
    "operation_failed": "não foi possível concluir a verificação",
}


class _Formatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix or "Uso: ")


class _Parser(argparse.ArgumentParser):
    def __init__(self, **kwargs):
        super().__init__(add_help=False, allow_abbrev=False, formatter_class=_Formatter, **kwargs)
        self._positionals.title = "Argumentos posicionais"
        self._optionals.title = "Opções"
        self.add_argument("-h", "--help", action="help", help="mostra esta ajuda e sai")

    def error(self, message):
        # A mensagem do argparse pode conter o valor rejeitado.
        raise InputError("invalid_arguments")


def _parser() -> _Parser:
    parser = _Parser(prog="certinel", description="Verifica a vigência de certificados em UTC.")
    parser.add_argument("--version", action="store_true", help="mostra a versão do pacote")
    commands = parser.add_subparsers(dest="command", title="Comandos", metavar="COMANDO")
    demo = commands.add_parser("demo", help="confere os resultados de uma demonstração local")
    check = commands.add_parser("check", help="lê um arquivo ou diretório local sem recursão")
    check.add_argument("path", metavar="CAMINHO", help="arquivo ou diretório de certificados")
    check.add_argument("--password-env", metavar="NOME", help="variável com a senha de PKCS#12")
    check.epilog = (
        f"Extensões: {', '.join(_KINDS)}. Limites por execução: {MAX_ENTRIES} entradas, "
        f"{MAX_FILES} arquivos, {MAX_BYTES} bytes por arquivo e {MAX_TOTAL_BYTES} bytes no total."
    )
    tls = commands.add_parser("tls", help="verifica o certificado de um destino TLS")
    tls.add_argument("host", metavar="HOST", help="nome ou IP do destino")
    tls.add_argument("--port", metavar="PORTA", type=int, default=443, help="porta TLS (padrão: 443)")
    tls.add_argument("--ca-file", metavar="ARQUIVO", help="autoridades certificadoras de confiança")
    acm = commands.add_parser("acm", help="consulta um certificado no ACM")
    acm.add_argument("arn", metavar="ARN", help="identificador do certificado")
    acm.add_argument("--profile", required=True, metavar="PERFIL", help="perfil explícito da conta")
    for command in (demo, check, tls, acm):
        formats = _FORMATS[:2] if command is demo else _FORMATS
        command.add_argument("--format", choices=formats, default="text", help="formato da saída")
        if command is not demo:
            command.add_argument("--warning-days", metavar="DIAS", type=int, default=30,
                                 help="limiar de alerta em dias (padrão: 30)")
            command.add_argument("--critical-days", metavar="DIAS", type=int, default=7,
                                 help="limiar crítico em dias (padrão: 7)")
    return parser


def _error(alias: str, exc: Exception) -> dict:
    code = "read_failed" if isinstance(exc, OSError) else "operation_failed"
    if isinstance(exc, InputError) and isinstance(exc.code, str) and exc.code in _ERRORS:
        code = exc.code
    return {"id": alias, "status": "error", "error": code}


def _assess(certs, alias: str, args: argparse.Namespace, now: datetime) -> list[dict]:
    if not certs:
        raise InputError("no_certificates")
    findings = []
    for index, cert in enumerate(certs, 1):
        result = evaluate(cert, now, args.warning_days, args.critical_days)
        fields = ("status", "reason", "not_before", "not_after", "remaining_seconds")
        findings.append({"id": f"{alias}.{index}", **{key: result[key] for key in fields}})
    return findings


_READ = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
_DIR = _READ | getattr(os, "O_DIRECTORY", 0)
_DIR_FD = os.open in os.supports_dir_fd and os.scandir in os.supports_fd and hasattr(os, "O_NOFOLLOW")


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


@contextmanager
def _fd(path: Path, flags: int, parent: int | None) -> Iterator[int]:
    fd = os.open(path, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _at_parent(path: Path) -> Iterator[tuple[Path, int | None]]:
    """Em POSIX, ancora cada componente em um diretório aberto sem seguir links."""
    if not _DIR_FD:
        for ancestor in reversed(path.parents):
            if _linked(ancestor.lstat()):
                raise InputError("symlink")
        yield path, None
        return

    parent = os.open(path.anchor or ".", _DIR)
    try:
        for part in path.parent.parts[int(bool(path.anchor)):]:
            child = os.open(part, _DIR, dir_fd=parent)
            os.close(parent)
            parent = child
        yield Path(path.name or "."), parent
    finally:
        os.close(parent)


def _inventory(path: Path, directory: int | None) -> list[tuple[Path, os.stat_result]]:
    items = []
    with os.scandir(directory if directory is not None else path) as entries:
        for index, entry in enumerate(entries):
            if index >= MAX_ENTRIES:
                raise InputError("too_many_entries")
            ref = Path(entry.name) if directory is not None else path / entry.name
            info = os.stat(ref, dir_fd=directory, follow_symlinks=False)
            if not _linked(info) and (stat.S_ISDIR(info.st_mode) or (
                stat.S_ISREG(info.st_mode) and ref.suffix.lower() not in _KINDS
            )):
                continue
            if len(items) >= MAX_FILES:
                raise InputError("too_many_files")
            items.append((ref, info))
    return sorted(items, key=lambda item: item[0].name)


def _read_regular(path: Path, parent: int | None, info: os.stat_result) -> bytes:
    with _fd(path, _READ, parent) as fd:
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened)
                or info.st_size != opened.st_size):
            raise InputError("file_changed")
        data = os.read(fd, info.st_size)
        end = os.fstat(fd)
        if (len(data) != info.st_size or end.st_size != info.st_size
                or end.st_mtime_ns != opened.st_mtime_ns):
            raise InputError("file_changed")
        return data


def _files(items, parent: int | None, args: argparse.Namespace, now: datetime) -> list[dict]:
    findings = []
    remaining = MAX_TOTAL_BYTES
    for index, (path, info) in enumerate(items, 1):
        alias = f"item-{index}"
        try:
            if _linked(info):
                raise InputError("symlink")
            if not stat.S_ISREG(info.st_mode):
                raise InputError("special_file")
            kind = _KINDS.get(path.suffix.lower())
            if not kind:
                raise InputError("unsupported_extension")
            if not info.st_size:
                raise InputError("empty_input")
            if info.st_size > MAX_BYTES:
                raise InputError("input_too_large")
            if info.st_size > remaining:
                raise InputError("total_too_large")
            password = None
            if kind == "pkcs12" and args.password_env is not None:
                value = os.environ.get(args.password_env)
                if value is None:
                    raise InputError("password_env_missing")
                password = value.encode("utf-8")
            # Reserva antes de ler. Uma falha de leitura ou análise não devolve a cota.
            remaining -= info.st_size
            data = _read_regular(path, parent, info)
            if kind == "x509":
                kind = "pem" if data.lstrip().startswith(b"-----BEGIN ") else "der"
            findings.extend(_assess(decode(data, kind, password), alias, args, now))
        except Exception as exc:
            findings.append(_error(alias, exc))
    return findings


def _check(args: argparse.Namespace, now: datetime) -> list[dict]:
    if args.password_env is not None and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.password_env):
        raise InputError("invalid_password_env")
    if not args.path or args.path.replace("\\", "/").startswith("//") or "://" in args.path:
        raise InputError("invalid_path")
    path = Path(args.path)
    if os.name == "nt" and path.absolute().drive.startswith("\\\\"):
        raise InputError("invalid_path")
    with _at_parent(path) as (ref, parent):
        info = os.stat(ref, dir_fd=parent, follow_symlinks=False)
        if _linked(info) or not stat.S_ISDIR(info.st_mode):
            return _files([(ref, info)], parent, args, now)
        handle = _fd(ref, _DIR, parent) if parent is not None else nullcontext(None)
        with handle as directory:
            if directory is not None and not os.path.samestat(info, os.fstat(directory)):
                raise InputError("file_changed")
            items = _inventory(ref, directory)
            if directory is None and not os.path.samestat(info, ref.lstat()):
                raise InputError("file_changed")
            return _files(items, directory, args, now)


def _demo() -> list[dict]:
    try:
        from .demo import run_demo
    except ImportError:
        raise InputError("demo_unavailable") from None
    result = run_demo()
    if not isinstance(result, dict) or type(result.get("ok")) is not bool:
        raise InputError("demo_invalid")
    checks = result.get("checks")
    if (not isinstance(checks, list) or not checks or type(result.get("total")) is not int
            or result["total"] != len(checks)):
        raise InputError("demo_invalid")
    findings = []
    for index, check in enumerate(checks, 1):
        if not isinstance(check, dict) or not {"id", "expected", "actual"} <= check.keys():
            raise InputError("demo_invalid")
        alias = f"demo-{index}"
        expected, actual = check["expected"], check["actual"]
        if expected is not None and type(actual) is type(expected) and actual == expected:
            findings.append({"id": alias, "status": "ok", "reason": "demo_match"})
        else:
            findings.append(_error(alias, InputError("demo_mismatch")))
    if not result["ok"] and all(row["status"] == "ok" for row in findings):
        findings.append(_error("demo", InputError("demo_mismatch")))
    return findings


def _findings(args: argparse.Namespace) -> list[dict]:
    if args.command == "demo":
        return _demo()
    if not 0 <= args.critical_days < args.warning_days <= 3650:
        raise InputError("invalid_thresholds")
    if args.command == "check":
        return _check(args, datetime.now(UTC))
    if args.command == "tls":
        certs = verified_tls(args.host, args.port, args.ca_file)
    elif args.command == "acm":
        certs = acm_certificate(args.arn, args.profile)
    else:
        raise InputError("invalid_arguments")
    return _assess(certs, "item-1", args, datetime.now(UTC))


def _emit(fmt: str, findings: list[dict]) -> int:
    if not findings:
        findings = [_error("entrada", InputError("no_certificates"))]
    status = max((row["status"] for row in findings), key=_EXIT.__getitem__)
    if fmt == "json":
        print(json.dumps({"schema": 1, "status": status, "findings": findings}, allow_nan=False))
    elif fmt == "prometheus":
        print("# HELP certinel_exit_code Resultado geral: 0 regular, 1 alerta, 2 crítico, 3 erro.")
        print("# TYPE certinel_exit_code gauge")
        print(f"certinel_exit_code {_EXIT[status]}")
        print("# HELP certinel_finding_code Resultado de cada verificação na mesma escala.")
        print("# TYPE certinel_finding_code gauge")
        for row in findings:
            print(f'certinel_finding_code{{id="{row["id"]}"}} {_EXIT[row["status"]]}')
        print("# HELP certinel_remaining_seconds Segundos até o fim da validade.")
        print("# TYPE certinel_remaining_seconds gauge")
        for row in findings:
            if "remaining_seconds" in row:
                print(f'certinel_remaining_seconds{{id="{row["id"]}"}} {row["remaining_seconds"]}')
    else:
        print(f"Resultado: {_LABEL[status]}")
        for row in findings:
            detail = _ERRORS[row["error"]] if "error" in row else _REASON[row["reason"]]
            dates = f"; validade: {row['not_before']} a {row['not_after']}" if "not_after" in row else ""
            print(f"{row['id']}: {_LABEL[row['status']]} ({detail}{dates})")
    return _EXIT[status]


def _error_format(argv: Sequence[str]) -> str:
    """Preserva o formato solicitado mesmo quando o argparse rejeita outro argumento."""
    fmt = "text"
    for i, arg in enumerate(argv):
        if arg == "--":
            break
        if arg == "--format" and i + 1 < len(argv) and argv[i + 1] in _FORMATS:
            fmt = argv[i + 1]
        elif arg.startswith("--format=") and arg[9:] in _FORMATS:
            fmt = arg[9:]
    return fmt


def _version() -> str:
    try:
        return metadata.version("certinel")
    except metadata.PackageNotFoundError:
        try:
            from . import __version__
        except ImportError:
            raise InputError("version_unavailable") from None
        return __version__


def main(argv: Sequence[str] | None = None) -> int:
    """Executa um comando e devolve o maior código de saída entre seus resultados."""
    argv = sys.argv[1:] if argv is None else argv
    fmt = _error_format(argv)
    try:
        args = _parser().parse_args(argv)
        if args.version and not args.command:
            print(f"certinel {_version()}")
            return 0
        if not args.command or args.version:
            raise InputError("invalid_arguments")
        fmt = args.format
        # O contrato público é o retorno das fontes. Diagnósticos de bibliotecas
        # podem incluir o certificado, o perfil ou o destino, mesmo sem exceção.
        previous = logging.root.manager.disable
        with (
            open(os.devnull, "w", encoding="utf-8") as sink,
            redirect_stdout(sink), redirect_stderr(sink), warnings.catch_warnings(),
        ):
            warnings.simplefilter("ignore")
            logging.disable(max(previous, logging.CRITICAL))
            try:
                findings = _findings(args)
            finally:
                logging.disable(previous)
    except Exception as exc:
        findings = [_error("entrada", exc)]
    return _emit(fmt, findings)
