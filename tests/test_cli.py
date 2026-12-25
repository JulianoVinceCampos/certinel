"""Exercita a interface com certificados efêmeros e fontes remotas simuladas."""

import json
import logging
import os
import runpy
import secrets
import socket
import stat
import sys
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType
from unittest.mock import Mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import NameOID

from certinel import cli


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Uma verificação local tentou usar uma fonte de rede")

    with TemporaryDirectory() as directory, monkeypatch.context() as patch:
        patch.chdir(directory)
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(socket.socket, "connect", forbidden)
        patch.setattr(cli, "verified_tls", forbidden)
        patch.setattr(cli, "acm_certificate", forbidden)
        yield Path(directory)


@pytest.fixture(scope="module")
def material():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "identidade-sintetica.invalid")])
    now = datetime.now(UTC).replace(microsecond=0)
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).not_valid_before(now - timedelta(days=90)))
    certs = {
        status: builder.serial_number(serial).not_valid_after(now + timedelta(days=days)).sign(key, hashes.SHA256())
        for serial, (status, days) in enumerate((("ok", 60), ("warning", 16), ("critical", -1)), 1)
    }
    return key, certs


@pytest.fixture
def invoke(capsys):
    def run(*args):
        code = cli.main([*args, "--format", "json"])
        captured = capsys.readouterr()
        assert captured.err == ""
        document = json.loads(captured.out)
        assert set(document) == {"schema", "status", "findings"}
        assert document["schema"] == 1
        assert document["findings"]
        assert document["status"] == ("ok", "warning", "critical", "error")[code]
        return code, document

    return run


def test_version_and_module_entry(monkeypatch, capsys):
    version = Mock(return_value="0.1.0")
    monkeypatch.setattr(cli.metadata, "version", version)
    monkeypatch.setattr(sys, "argv", ["certinel", "--version"])
    with pytest.raises(SystemExit) as result:
        runpy.run_module("certinel.__main__", run_name="__main__")
    assert result.value.code == 0
    assert capsys.readouterr().out == "certinel 0.1.0\n"
    version.assert_called_once_with("certinel")


def test_source_version(monkeypatch, capsys):
    monkeypatch.setattr(cli.metadata, "version", Mock(side_effect=cli.metadata.PackageNotFoundError))
    monkeypatch.setattr(sys.modules["certinel"], "__version__", "0.1.0", raising=False)
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out == "certinel 0.1.0\n"


@pytest.mark.parametrize("command", [[], ["check"], ["demo"], ["tls"], ["acm"]])
def test_help_in_portuguese(command, capsys):
    with pytest.raises(SystemExit) as result:
        cli.main([*command, "--help"])
    assert result.value.code == 0
    out = capsys.readouterr().out
    assert "Uso: certinel" in out
    assert "mostra esta ajuda" in out
    assert "show this help" not in out


@pytest.mark.parametrize(("suffix", "encoding", "bundle"), [
    (".pem", "PEM", False), (".DER", "DER", False), (".crt", "DER", False),
    (".CeR", "PEM", False), (".p7b", "DER", True), (".p7c", "PEM", True),
])
def test_local_formats(suffix, encoding, bundle, material, invoke):
    _, certs = material
    fmt = getattr(serialization.Encoding, encoding)
    data = pkcs7.serialize_certificates([certs["ok"]], fmt) if bundle else certs["ok"].public_bytes(fmt)
    path = Path("nome-reservado" + suffix)
    path.write_bytes(data)
    code, doc = invoke("check", str(path))
    assert code == 0
    row, = doc["findings"]
    assert set(row) == {"id", "status", "reason", "not_before", "not_after", "remaining_seconds"}
    assert row["not_before"] == certs["ok"].not_valid_before_utc.isoformat()
    assert row["not_after"] == certs["ok"].not_valid_after_utc.isoformat()
    assert row["remaining_seconds"] > 0
    assert row["reason"] == "valid"
    assert "nome-reservado" not in json.dumps(doc)
    assert "identidade-sintetica" not in json.dumps(doc)


@pytest.mark.parametrize(("statuses", "bad", "exit_code"), [
    (["ok"], False, 0), (["warning", "ok"], False, 1),
    (["critical", "warning", "ok"], False, 2), (["critical", "warning", "ok"], True, 3),
])
def test_directory_worst_verdict(statuses, bad, exit_code, material, invoke):
    _, certs = material
    Path("segredo.pem").write_bytes(b"".join(certs[s].public_bytes(serialization.Encoding.PEM) for s in statuses))
    Path("ignorado.txt").write_bytes(b"texto")
    nested = Path("subdiretorio")
    nested.mkdir()
    (nested / "invalido.der").write_bytes(b"invalido")
    if bad:
        Path("a-reservado.der").write_bytes(b"conteudo-reservado")
    code, doc = invoke("check", ".")
    assert code == exit_code
    rows = doc["findings"]
    assert sorted(row["status"] for row in rows) == sorted(statuses + (["error"] if bad else []))
    assert len({row["id"] for row in rows}) == len(rows)
    assert all(token not in json.dumps(doc) for token in ("segredo", "reservado", "subdiretorio"))


@pytest.mark.parametrize(("target", "expected"), [
    (".", "no_certificates"), ("vazio.der", "empty_input"),
    ("ignorado.txt", "unsupported_extension"), ("ausente.pfx", "read_failed"),
    ("//destino.invalid/certificado.pem", "invalid_path"),
])
def test_no_verdict(target, expected, invoke):
    Path("ignorado.txt").write_text("nenhum certificado", encoding="utf-8")
    if target == "vazio.der":
        Path(target).touch()
    code, doc = invoke("check", target)
    assert code == 3
    assert doc["findings"][0]["error"] == expected


def test_decoder_with_no_certificates(monkeypatch, invoke):
    Path("vazio.p7b").write_bytes(b"amostra")
    monkeypatch.setattr(cli, "decode", Mock(return_value=[]))
    code, doc = invoke("check", "vazio.p7b")
    assert code == 3
    assert doc["findings"][0]["error"] == "no_certificates"


@pytest.mark.parametrize(("bound", "ext", "error"), [
    ("MAX_FILES", ".pem", "too_many_files"), ("MAX_ENTRIES", ".txt", "too_many_entries"),
])
def test_directory_limit_before_decoding(monkeypatch, bound, ext, error, invoke):
    monkeypatch.setattr(cli, bound, 2)
    read = Mock()
    monkeypatch.setattr(cli, "_read_regular", read)
    for index in range(3):
        Path(f"amostra{index}{ext}").write_bytes(b"x")
    code, doc = invoke("check", ".")
    assert code == 3
    assert doc["findings"][0]["error"] == error
    read.assert_not_called()


def test_read_budget_includes_invalid_files(monkeypatch, invoke):
    monkeypatch.setattr(cli, "MAX_TOTAL_BYTES", 4)
    read = Mock(wraps=cli._read_regular)
    monkeypatch.setattr(cli, "_read_regular", read)
    for name in ("a.der", "b.der"):
        Path(name).write_bytes(b"xxxx")
    with Path("c.der").open("wb") as file:
        file.truncate(cli.MAX_BYTES + 1)
    code, doc = invoke("check", ".")
    assert code == 3
    assert [row["error"] for row in doc["findings"]] == ["invalid_encoding", "total_too_large", "input_too_large"]
    read.assert_called_once()


def test_short_read_fails_closed(monkeypatch, invoke):
    Path("amostra.der").write_bytes(b"1234")
    read = Mock(return_value=b"1")
    monkeypatch.setattr(cli.os, "read", read)
    code, doc = invoke("check", "amostra.der")
    assert code == 3
    assert doc["findings"][0]["error"] == "file_changed"
    assert read.call_args.args[1] == 4


def test_unsafe_entry_types_never_reach_reader(monkeypatch, invoke):
    # Cobre também plataformas onde a criação de um FIFO ou link exige outro sistema ou privilégio.
    entries = [
        (Path("a.pem"), Mock(st_mode=stat.S_IFIFO, st_file_attributes=0)),
        (Path("b.pem"), Mock(st_mode=stat.S_IFLNK, st_file_attributes=0)),
        (Path("c.pem"), Mock(st_mode=stat.S_IFREG, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)),
    ]
    monkeypatch.setattr(cli, "_inventory", Mock(return_value=entries))
    read = Mock()
    monkeypatch.setattr(cli, "_read_regular", read)
    code, doc = invoke("check", ".")
    assert code == 3
    assert [row["error"] for row in doc["findings"]] == ["special_file", "symlink", "symlink"]
    read.assert_not_called()


def test_symlink_to_file_or_parent(invoke):
    folder = Path("origem")
    folder.mkdir()
    (folder / "real.pem").write_bytes(b"amostra")
    try:
        Path("atalho").symlink_to(folder, target_is_directory=True)
        Path("link.pem").symlink_to(folder / "real.pem")
    except (NotImplementedError, OSError):
        pytest.skip("Criação de links simbólicos indisponível")
    for name in ("atalho", "atalho/real.pem", "link.pem"):
        assert invoke("check", name)[0] == 3
    code, doc = invoke("check", ".")
    assert code == 3
    assert [row["error"] for row in doc["findings"]] == ["symlink", "symlink"]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="O sistema não oferece FIFO")
def test_fifo_never_opened(monkeypatch, invoke):
    os.mkfifo("amostra.pem")
    original = os.open

    def guarded(path, flags, *args, **kwargs):
        if Path(path).name == "amostra.pem":
            pytest.fail("Tentou abrir um FIFO")
        return original(path, flags, *args, **kwargs)

    monkeypatch.setattr(cli.os, "open", guarded)
    for path in ("amostra.pem", "."):
        code, doc = invoke("check", path)
        assert code == 3
        assert doc["findings"][0]["error"] == "special_file"


def test_pkcs12_no_password_guessing(monkeypatch, material, invoke):
    key, certs = material
    password = secrets.token_hex(16)
    variable = "CERTINEL_TESTE_EFEMERO"
    path = Path("amostra.PFX")
    path.write_bytes(pkcs12.serialize_key_and_certificates(
        None, key, certs["ok"], None, serialization.BestAvailableEncryption(password.encode())
    ))
    decode = Mock(wraps=cli.decode)
    monkeypatch.setattr(cli, "decode", decode)
    monkeypatch.setenv(variable, password)
    code, doc = invoke("check", str(path), "--password-env", variable)
    assert code == 0
    assert decode.call_count == 1 and decode.call_args.args[1:] == ("pkcs12", password.encode())
    assert password not in json.dumps(doc) and variable not in json.dumps(doc)

    for explicit, supplied in ((False, password), (True, "valor-sintetico-incorreto")):
        decode.reset_mock()
        monkeypatch.setenv(variable, supplied)
        options = ["--password-env", variable] if explicit else []
        code, doc = invoke("check", str(path), *options)
        assert code == 3 and doc["findings"][0]["error"] == "invalid_container"
        assert decode.call_count == 1
        assert decode.call_args.args[2] == (supplied.encode() if explicit else None)
        assert all(token not in json.dumps(doc) for token in (password, supplied, variable))

    monkeypatch.delenv(variable)
    decode.reset_mock()
    assert invoke("check", str(path), "--password-env", variable)[1]["findings"][0]["error"] == "password_env_missing"
    decode.assert_not_called()
    Path("publico.der").write_bytes(certs["ok"].public_bytes(serialization.Encoding.DER))
    assert invoke("check", "publico.der", "--password-env", variable)[0] == 0
    assert decode.call_args.args[2] is None


@pytest.mark.parametrize(("source", "command", "forwarded"), [
    ("verified_tls", ["tls", "par.invalid"], ("par.invalid", 443, None)),
    ("verified_tls", ["tls", "par.invalid", "--port", "8443", "--ca-file", "ca-sintetica.pem"],
     ("par.invalid", 8443, "ca-sintetica.pem")),
    ("acm_certificate", ["acm", "arn-sintetico", "--profile", "perfil-sintetico"],
     ("arn-sintetico", "perfil-sintetico")),
])
def test_explicit_remote_dispatch(monkeypatch, material, source, command, forwarded, invoke):
    _, certs = material
    fetch = Mock(return_value=[certs["ok"], certs["warning"]])
    monkeypatch.setattr(cli, source, fetch)
    code, doc = invoke(*command, "--warning-days", "40", "--critical-days", "20")
    assert code == 2
    assert [row["status"] for row in doc["findings"]] == ["ok", "critical"]
    fetch.assert_called_once_with(*forwarded)
    assert all(str(arg) not in json.dumps(doc) for arg in forwarded if isinstance(arg, str))


def test_dependency_diagnostics_stay_private(monkeypatch, caplog, invoke):
    def noisy(*args):
        print("diagnostico-reservado")
        print("diagnostico-reservado", file=sys.stderr)
        logging.getLogger("certinel.teste").warning("diagnostico-reservado")
        warnings.warn("diagnostico-reservado", UserWarning, stacklevel=1)
        raise cli.InputError("tls_error")

    monkeypatch.setattr(cli, "verified_tls", noisy)
    before = logging.root.manager.disable
    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always")
        code, doc = invoke("tls", "par.invalid")
    assert code == 3 and doc["findings"][0]["error"] == "tls_error"
    assert not captured and "diagnostico-reservado" not in caplog.text + json.dumps(doc)
    assert logging.root.manager.disable == before


@pytest.mark.parametrize("exc", [ValueError("detalhe-reservado"), cli.InputError("detalhe-reservado")])
def test_exception_redaction(monkeypatch, exc, invoke):
    monkeypatch.setattr(cli, "verified_tls", Mock(side_effect=exc))
    code, doc = invoke("tls", "par.invalid")
    assert code == 3
    assert doc["findings"][0]["error"] == "operation_failed"
    assert "reservado" not in json.dumps(doc) and "par.invalid" not in json.dumps(doc)


@pytest.mark.parametrize("command", [
    ["tls", "par.invalid", "--critical-days", "30"], ["acm", "reservado"],
    ["tls", "par.invalid", "--port", "reservado"], ["check", ".", "--warning-days", "3651"],
    ["check", ".", "--password-env", "nome=reservado"], ["check", ".", "--password", "reservado"],
])
def test_invalid_options_are_safe_before_io(command, invoke):
    code, doc = invoke(*command)
    assert code == 3
    assert all(text not in json.dumps(doc) for text in ("reservado", "par.invalid"))


def test_text_and_prometheus(material, capsys):
    _, certs = material
    Path("privado.crt").write_bytes(certs["warning"].public_bytes(serialization.Encoding.PEM))
    assert cli.main(["check", "privado.crt"]) == 1
    text = capsys.readouterr().out
    assert "Resultado: alerta" in text and "validade:" in text
    assert cli.main(["check", "privado.crt", "--format=prometheus"]) == 1
    metrics = capsys.readouterr().out
    assert "certinel_exit_code 1\n" in metrics
    assert 'certinel_finding_code{id="item-1.1"} 1\n' in metrics
    assert 'certinel_remaining_seconds{id="item-1.1"}' in metrics
    assert "privado" not in text + metrics


_DEMO_CHECK = {"id": "caso-reservado", "expected": "critical", "actual": "critical"}


@pytest.mark.parametrize(("result", "exit_code"), [
    ({"ok": True, "total": 1, "checks": [_DEMO_CHECK]}, 0),
    ({"ok": False, "total": 1, "checks": [_DEMO_CHECK]}, 3),
    ({"ok": True, "total": 1, "checks": [dict(_DEMO_CHECK, actual="valor-reservado")]}, 3),
    ({"ok": True, "total": 0, "checks": []}, 3),
    ({"ok": True, "total": 2, "checks": [_DEMO_CHECK]}, 3),
    ({"ok": True, "total": 1, "checks": [{"id": "sem-resultados"}]}, 3),
])
def test_demo_verifies_each_expectation(result, exit_code, monkeypatch, invoke):
    demo = ModuleType("certinel.demo")
    demo.run_demo = Mock(return_value=result)
    monkeypatch.setitem(sys.modules, "certinel.demo", demo)
    code, doc = invoke("demo")
    assert code == exit_code
    assert "reservado" not in json.dumps(doc)
    demo.run_demo.assert_called_once_with()


def test_demo_unavailable_is_safe(monkeypatch, invoke):
    monkeypatch.setitem(sys.modules, "certinel.demo", None)
    code, doc = invoke("demo")
    assert code == 3
    assert doc["findings"][0]["error"] == "demo_unavailable"
