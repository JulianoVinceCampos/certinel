"""Lê contêineres de certificados com limite de tamanho e informa a validade em UTC."""

import re
from base64 import b64decode
from collections.abc import Iterator
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InternalError, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

MAX_BYTES = 4 * 1024 * 1024
_MAX_CERTS = 32
_SPACE = b" \t\r\n"
_PEM_BLOCK = re.compile(
    rb"-----BEGIN (?P<label>CERTIFICATE|PKCS7|PKCS #7 SIGNED DATA)-----[ \t]*\r?\n"
    rb"(?P<body>[A-Za-z0-9+/= \t\r\n]+)\n-----END (?P=label)-----[ \t]*(?:\r?\n[ \t\r\n]*|\Z)"
)


class InputError(ValueError):
    """Erro de entrada com código público que independe do conteúdo."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def _single_der(data: bytes) -> bytes:
    """Confere só o comprimento da SEQUENCE externa, pois o leitor pode aceitar bytes extras no fim."""
    if len(data) < 2 or data[0] != 0x30:
        raise InputError("invalid_encoding")
    start, size = 2, data[1]
    if size & 0x80:
        width = size & 0x7F
        start += width
        if not width or start > len(data) or data[2] == 0:
            raise InputError("invalid_encoding")
        size = int.from_bytes(data[2:start], "big")
        if size < 128:
            raise InputError("invalid_encoding")
    if start + size != len(data):
        raise InputError("invalid_encoding")
    return data


def _pem_payloads(data: bytes, labels: tuple[bytes, ...]) -> Iterator[bytes]:
    data = data.strip(_SPACE)
    offset = 0
    while offset < len(data):
        block = _PEM_BLOCK.match(data, offset)
        if block is None or block["label"] not in labels:
            raise InputError("invalid_pem")
        body = block["body"].translate(None, _SPACE)
        yield _single_der(b64decode(body, validate=True))
        offset = block.end()


def _pkcs12_certs(data: bytes, password: bytes | None) -> list[x509.Certificate]:
    key, leaf, additional = pkcs12.load_key_and_certificates(_single_der(data), password)
    if key is None or leaf is None:
        raise InputError("missing_key_or_certificate")
    if key.public_key() != leaf.public_key():
        raise InputError("key_mismatch")
    certificates = [leaf, *additional]
    if len(certificates) > _MAX_CERTS:
        raise InputError("too_many_certificates")
    return list(dict.fromkeys(certificates))


def decode(data: bytes, kind: str, password: bytes | None = None) -> list[x509.Certificate]:
    """Lê apenas o formato solicitado. No PKCS#12, o certificado folha vem sempre primeiro."""
    if not isinstance(data, bytes):
        raise InputError("invalid_data")
    if len(data) > MAX_BYTES:
        raise InputError("input_too_large")
    if not data:
        raise InputError("empty_input")
    if password is not None and not isinstance(password, bytes):
        raise InputError("invalid_password_type")

    try:
        if kind == "pem":
            certificates = []
            for payload in _pem_payloads(data, (b"CERTIFICATE",)):
                if len(certificates) == _MAX_CERTS:
                    raise InputError("too_many_certificates")
                certificates.append(x509.load_der_x509_certificate(payload))
        elif kind == "der":
            return [x509.load_der_x509_certificate(_single_der(data))]
        elif kind == "pkcs7":
            if data.lstrip(_SPACE).startswith(b"-----BEGIN "):
                (payload,) = _pem_payloads(data, (b"PKCS7", b"PKCS #7 SIGNED DATA"))
            else:
                payload = _single_der(data)
            certificates = pkcs7.load_der_pkcs7_certificates(payload)
        elif kind == "pkcs12":
            return _pkcs12_certs(data, password)
        else:
            raise InputError("unsupported_kind")
        if not certificates:
            raise InputError("no_certificates")
        if len(certificates) > _MAX_CERTS:
            raise InputError("too_many_certificates")
        return certificates
    except InputError:
        raise
    except (ValueError, TypeError, OverflowError, UnsupportedAlgorithm, InternalError):
        # Lança o erro fora do except para não expor o diagnóstico do leitor no erro público.
        pass
    raise InputError("invalid_container")


def evaluate(
    cert: x509.Certificate, now: datetime, warning_days: int, critical_days: int
) -> dict[str, str | int]:
    """Avalia a validade em um instante com fuso horário. Só arredonda os segundos para baixo no relatório."""
    for days in (warning_days, critical_days):
        if not isinstance(days, int) or isinstance(days, bool):
            raise InputError("invalid_thresholds")
    if not 0 <= critical_days < warning_days <= 3650:
        raise InputError("invalid_thresholds")
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise InputError("invalid_now")

    before, after = cert.not_valid_before_utc, cert.not_valid_after_utc
    remaining = after - now
    if now >= after:
        status, reason = "critical", "expired"
    elif now < before:
        status, reason = "critical", "not_yet_valid"
    elif remaining <= timedelta(days=critical_days):
        status, reason = "critical", "expiring"
    elif remaining <= timedelta(days=warning_days):
        status, reason = "warning", "expiring"
    else:
        status, reason = "ok", "valid"
    return {
        "status": status,
        "reason": reason,
        "not_before": before.isoformat(),
        "not_after": after.isoformat(),
        "remaining_seconds": remaining // timedelta(seconds=1),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }
