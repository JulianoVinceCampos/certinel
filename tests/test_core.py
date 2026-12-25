"""Contract tests using only disposable keys, certificates and passwords in memory."""

import hashlib
import re
from datetime import UTC, datetime, timedelta, timezone
from secrets import token_hex

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    pkcs7,
    pkcs12,
)
from cryptography.x509.oid import NameOID

from certinel.core import MAX_BYTES, InputError, decode, evaluate

_DAY = timedelta(days=1)
_TICK = timedelta(microseconds=1)
_START = datetime(2030, 1, 1, tzinfo=UTC)
_END = _START + 90 * _DAY


def _identity(serial: int) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"sample-{serial}.invalid")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(_START)
        .not_valid_after(_END)
        .sign(key, hashes.SHA256())
    )
    return key, cert


@pytest.fixture(scope="module")
def identity():
    return _identity(1)


@pytest.fixture(scope="module")
def extra():
    return _identity(2)[1]


@pytest.fixture(scope="module")
def protected(identity, extra):
    key, leaf = identity
    password = token_hex(16).encode("ascii")
    blob = pkcs12.serialize_key_and_certificates(
        None, key, leaf, [extra, leaf, extra], BestAvailableEncryption(password)
    )
    return blob, password


def _rejection(blob: bytes, kind: str, password: bytes | None = None) -> str:
    with pytest.raises(InputError) as caught:
        decode(blob, kind, password)
    error = caught.value
    assert re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", error.code)
    assert error.args == (error.code,)
    assert error.__cause__ is None and error.__context__ is None
    return error.code


def test_pem_bundle_preserves_order(identity, extra):
    leaf = identity[1]
    first = leaf.public_bytes(Encoding.PEM).replace(b"\n", b"\r\n")
    assert decode(b"\r\n" + first + b" \t\n" + extra.public_bytes(Encoding.PEM), "pem") == [
        leaf,
        extra,
    ]


@pytest.mark.parametrize("position", range(3), ids=["first", "middle", "last"])
def test_pem_rejects_mixed_key_at_any_position(identity, position):
    key, cert = identity
    blocks = [cert.public_bytes(Encoding.PEM)] * 2
    blocks.insert(position, key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    assert _rejection(b"".join(blocks), "pem") == "invalid_pem"


def test_pem_rejects_text_and_broken_blocks(identity):
    pem = identity[1].public_bytes(Encoding.PEM)
    broken = b"-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----\n"
    for blob in (b"text\n" + pem, pem + b"text", pem + broken, pem + pem.splitlines()[0]):
        _rejection(blob, "pem")


def test_der_reads_a_single_certificate(identity):
    cert = identity[1]
    der = cert.public_bytes(Encoding.DER)
    assert decode(der, "der") == [cert]
    _rejection(der + der, "der")
    _rejection(der[:-1], "der")


@pytest.mark.parametrize("encoding", [Encoding.PEM, Encoding.DER])
def test_pkcs7_reads_all_certificates_and_rejects_a_suffix(identity, extra, encoding):
    leaf = identity[1]
    data = pkcs7.serialize_certificates([leaf, extra], encoding)
    assert set(decode(data, "pkcs7")) == {leaf, extra}
    _rejection(data + b"suffix", "pkcs7")
    _rejection(data + data, "pkcs7")


def test_pkcs7_with_no_certificates(identity):
    key, cert = identity
    data = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"sample")
        .add_signer(cert, key, hashes.SHA256())
        .sign(Encoding.DER, [pkcs7.PKCS7Options.NoCerts])
    )
    _rejection(data, "pkcs7")


def test_kind_is_exact_and_does_not_fall_back(identity):
    cert = identity[1]
    pem = cert.public_bytes(Encoding.PEM)
    for kind in ("PEM", "pem ", "pfx", "unknown"):
        assert _rejection(pem, kind) == "unsupported_kind"
    _rejection(pem, "der")
    _rejection(pem, "pkcs7")
    _rejection(pkcs7.serialize_certificates([cert], Encoding.PEM), "pem")


def test_pkcs12_returns_only_leaf_and_distinct_additional_certificates(identity, extra, protected):
    blob, password = protected
    assert decode(blob, "pkcs12", password) == [identity[1], extra]
    _rejection(blob + b"suffix", "pkcs12", password)


def test_pkcs12_unencrypted_pair_needs_no_password(identity):
    key, cert = identity
    blob = pkcs12.serialize_key_and_certificates(None, key, cert, None, NoEncryption())
    assert decode(blob, "pkcs12") == [cert]


@pytest.mark.parametrize("absent", [True, False], ids=["absent", "wrong"])
def test_pkcs12_uses_only_the_supplied_password(protected, absent, monkeypatch):
    blob, password = protected
    supplied = None if absent else password + b"x"
    calls = []
    load = pkcs12.load_key_and_certificates

    def counted(data, candidate):
        calls.append(candidate is supplied)
        return load(data, candidate)

    monkeypatch.setattr(pkcs12, "load_key_and_certificates", counted)
    assert _rejection(blob, "pkcs12", supplied) == "invalid_container"
    assert calls == [True]


@pytest.mark.parametrize("key_only", [True, False], ids=["no_certificate", "no_key"])
def test_pkcs12_rejects_an_incomplete_pair(identity, key_only):
    key, cert = identity
    blob = pkcs12.serialize_key_and_certificates(
        None, key if key_only else None, None, None if key_only else [cert], NoEncryption()
    )
    assert _rejection(blob, "pkcs12") == "missing_key_or_certificate"


def test_pkcs12_checks_the_returned_public_key(identity, extra, protected, monkeypatch):
    # The serializer itself refuses mismatched pairs. Isolate the consumer's check instead.
    blob, password = protected
    monkeypatch.setattr(pkcs12, "load_key_and_certificates", lambda *args: (identity[0], extra, []))
    assert _rejection(blob, "pkcs12", password) == "key_mismatch"


def test_parser_diagnostics_are_not_exposed(protected, monkeypatch, capsys, caplog):
    blob, password = protected

    def failure(data, candidate):
        raise ValueError(candidate.decode("ascii") + data[:8].hex())

    monkeypatch.setattr(pkcs12, "load_key_and_certificates", failure)
    assert _rejection(blob, "pkcs12", password) == "invalid_container"
    assert capsys.readouterr() == ("", "")
    assert not caplog.records


@pytest.mark.parametrize("kind", ["pem", "der", "pkcs7", "pkcs12"])
def test_empty_and_malformed_inputs(kind):
    assert _rejection(b"", kind) == "empty_input"
    _rejection(b"not a certificate", kind)
    _rejection(b"\x30\x03\x00\x00\x00", kind)


def test_byte_limit_is_inclusive(identity):
    assert MAX_BYTES == 4 * 1024 * 1024
    cert = identity[1]
    padded = cert.public_bytes(Encoding.PEM).ljust(MAX_BYTES, b" ")
    assert decode(padded, "pem") == [cert]
    assert _rejection(padded + b" ", "pem") == "input_too_large"


@pytest.fixture(scope="module")
def batch(identity, extra):
    return [identity[1], extra, *(_identity(i)[1] for i in range(3, 34))]


@pytest.mark.parametrize("kind", ["pem", "pkcs7", "pkcs12"])
@pytest.mark.parametrize("count", [32, 33])
def test_certificate_count_limit(identity, batch, kind, count):
    certs = batch[:count]
    if kind == "pem":
        data = b"".join(cert.public_bytes(Encoding.PEM) for cert in certs)
    elif kind == "pkcs7":
        data = pkcs7.serialize_certificates(certs, Encoding.DER)
    else:
        data = pkcs12.serialize_key_and_certificates(
            None, identity[0], certs[0], certs[1:], NoEncryption()
        )
    if count == 32:
        assert set(decode(data, kind)) == set(certs)
    else:
        assert _rejection(data, kind) == "too_many_certificates"


def test_duplicates_do_not_bypass_the_pkcs12_limit(identity, extra):
    key, leaf = identity
    data = pkcs12.serialize_key_and_certificates(None, key, leaf, [extra] * 32, NoEncryption())
    assert _rejection(data, "pkcs12") == "too_many_certificates"


@pytest.mark.parametrize(
    ("now", "status", "reason", "seconds"),
    [
        (_START - _TICK, "critical", "not_yet_valid", 90 * 86400),
        (_START, "ok", "valid", 90 * 86400),
        (_END - 30 * _DAY - _TICK, "ok", "valid", 30 * 86400),
        (_END - 30 * _DAY, "warning", "expiring", 30 * 86400),
        (_END - 7 * _DAY - _TICK, "warning", "expiring", 7 * 86400),
        (_END - 7 * _DAY, "critical", "expiring", 7 * 86400),
        (_END - _TICK, "critical", "expiring", 0),
        (_END, "critical", "expired", 0),
        (_END + _TICK, "critical", "expired", -1),
        (_END + _DAY, "critical", "expired", -86400),
    ],
)
def test_evaluate_validity_boundaries(identity, now, status, reason, seconds):
    cert = identity[1]
    local_now = now.astimezone(timezone(timedelta(hours=5, minutes=30)))
    report = evaluate(cert, local_now, warning_days=30, critical_days=7)
    assert report == {
        "status": status,
        "reason": reason,
        "not_before": _START.isoformat(),
        "not_after": _END.isoformat(),
        "remaining_seconds": seconds,
        "sha256": hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
    }
    assert type(report["remaining_seconds"]) is int


@pytest.mark.parametrize(
    ("warning", "critical"),
    [(30, -1), (0, 0), (7, 7), (4, 5), (3651, 0), (30, False), (True, 0), (30.0, 7), (30, "7")],
)
def test_invalid_thresholds(identity, warning, critical):
    with pytest.raises(InputError, match="^invalid_thresholds$"):
        evaluate(identity[1], _START, warning, critical)


def test_threshold_extremes_and_naive_clock(identity):
    cert = identity[1]
    assert evaluate(cert, _END - _TICK, 3650, 0)["status"] == "warning"
    with pytest.raises(InputError, match="^invalid_now$"):
        evaluate(cert, _START.replace(tzinfo=None), 30, 7)
