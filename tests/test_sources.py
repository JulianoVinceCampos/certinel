"""Offline source tests: synthetic PKI, one loopback listener and an in-memory AWS SDK."""

import os
import socket
import ssl
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, call, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from certinel import sources
from certinel.core import InputError

_LOOPBACK = "127.0.0.1"
_REGION = "eu-west-3"
_ACCOUNT = "000000000001"
_ID = "1234abcd-0000-4000-8000-000000000001"
_ARN = f"arn:aws:acm:{_REGION}:{_ACCOUNT}:certificate/{_ID}"
_PROFILE = "test-reader"
_PEM = serialization.Encoding.PEM


def _issue(name, issuer=None, *, address=None, expired=False):
    """Create a test CA, or a server certificate with an IP SAN when address is set."""
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    signer, issuer_name = (key, subject) if issuer is None else (issuer[0], issuer[1].subject)
    ca = address is None
    usage = x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now + timedelta(days=-1 if expired else 2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address(address))]), False
        ).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
    return key, builder.sign(signer, hashes.SHA256())


@contextmanager
def _pem_path(data):
    # ssl.load_cert_chain needs a path. Use an anonymous RAM file, never a disk key.
    with os.fdopen(os.memfd_create("test-pem"), "w+b") as stream:
        stream.write(data)
        stream.seek(0)
        yield f"/proc/self/fd/{stream.fileno()}"


@contextmanager
def _loopback_server(identity):
    key, leaf = identity
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    key_pem = key.private_bytes(
        _PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with _pem_path(key_pem + leaf.public_bytes(_PEM)) as path:
        context.load_cert_chain(path)

    def serve(listener):
        raw, _ = listener.accept()
        with raw:
            raw.settimeout(5)
            try:
                with context.wrap_socket(raw, server_side=True):
                    pass
            except ssl.SSLError:
                # The client sends a TLS alert when verification fails.
                pass

    with (
        socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        listener.settimeout(5)
        listener.bind((_LOOPBACK, 0))
        listener.listen(1)
        future = pool.submit(serve, listener)
        try:
            yield listener.getsockname()[1]
        finally:
            future.result(timeout=6)


class _SourceCase(unittest.TestCase):
    @contextmanager
    def fails_with(self, code):
        with self.assertRaises(InputError) as error:
            yield
        self.assertEqual(error.exception.code, code)


@unittest.skipUnless(
    hasattr(os, "memfd_create") and os.path.isdir("/proc/self/fd"),
    "diskless stdlib TLS fixtures require Linux memfd and procfs",
)
class LoopbackTLSTests(_SourceCase):
    @classmethod
    def setUpClass(cls):
        cls.ca = _issue("Test root")

    def test_verified_leaf_only(self):
        server = _issue("Test server", self.ca, address=_LOOPBACK)
        with _pem_path(self.ca[1].public_bytes(_PEM)) as ca, _loopback_server(server) as port:
            self.assertEqual(sources.verified_tls(_LOOPBACK, port, ca), [server[1]])

    def test_wrong_name_untrusted_and_expired_all_fail_before_decode(self):
        cases = {
            "wrong SAN": _issue("Test server", self.ca, address="127.0.0.2"),
            "other CA": _issue("Test server", _issue("Other root"), address=_LOOPBACK),
            "expired": _issue("Test server", self.ca, address=_LOOPBACK, expired=True),
        }
        with (
            _pem_path(self.ca[1].public_bytes(_PEM)) as ca,
            patch.object(sources, "decode") as decode,
        ):
            for reason, server in cases.items():
                with self.subTest(reason=reason), _loopback_server(server) as port:
                    with self.fails_with("tls_error"):
                        sources.verified_tls(_LOOPBACK, port, ca)
            decode.assert_not_called()


class TLSTargetTests(_SourceCase):
    def test_invalid_targets_fail_before_trust_setup_or_resolution(self):
        with (
            patch.object(ssl, "create_default_context", side_effect=AssertionError),
            patch.object(socket, "getaddrinfo", side_effect=AssertionError),
        ):
            for host in ("", "*", "*.invalid", "a,b", "127.0.0.1/32", "https://a.invalid", "a\0b"):
                with self.subTest(host=host), self.fails_with("invalid_tls_host"):
                    sources.verified_tls(host, 443)
            for port in (0, 65536, True, "443"):
                with self.subTest(port=port), self.fails_with("invalid_tls_port"):
                    sources.verified_tls(_LOOPBACK, port)
            with self.fails_with("invalid_ca_file"):
                sources.verified_tls(_LOOPBACK, 443, "")

    def test_unusable_ca_never_falls_back_to_default_trust(self):
        with (
            patch.object(ssl, "create_default_context", side_effect=OSError) as context,
            patch.object(socket, "getaddrinfo", side_effect=AssertionError),
            self.fails_with("tls_trust_setup_failed"),
        ):
            sources.verified_tls(_LOOPBACK, 443, "test-ca")
        context.assert_called_once_with(ssl.Purpose.SERVER_AUTH, cafile="test-ca")

    def test_connect_failure_does_not_try_another_address(self):
        first = (_LOOPBACK, 443)
        peers = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", addr)
            for addr in (first, ("127.0.0.2", 443))
        ]
        with (
            patch.object(ssl, "create_default_context") as context,
            patch.object(socket, "getaddrinfo", return_value=peers) as resolve,
            patch.object(socket, "socket") as new_socket,
        ):
            raw = new_socket.return_value.__enter__.return_value
            raw.connect.side_effect = TimeoutError()
            with self.fails_with("tls_connection_failed"):
                sources.verified_tls("unit.invalid", 443)
            context.assert_called_once_with(ssl.Purpose.SERVER_AUTH, cafile=None)
            resolve.assert_called_once_with(
                "unit.invalid", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
            )
            new_socket.assert_called_once()
            raw.connect.assert_called_once_with(first)
            timeout = raw.settimeout.call_args.args[0]
            self.assertTrue(0 < timeout <= 5)
            context.return_value.wrap_socket.assert_not_called()


class _SDKError(Exception):
    pass


class ACMTests(_SourceCase):
    @classmethod
    def setUpClass(cls):
        root = _issue("Test root")
        intermediate = _issue("Test intermediate", root)
        _, leaf = _issue("Test server", intermediate, address=_LOOPBACK)
        cls.certs = [leaf, intermediate[1], root[1]]
        cls.pems = [cert.public_bytes(_PEM).decode("ascii") for cert in cls.certs]

    def setUp(self):
        self.sts = Mock(spec_set=["get_caller_identity"])
        self.acm = Mock(spec_set=["get_certificate"])
        clients = {"sts": self.sts, "acm": self.acm}
        self.client = Mock(side_effect=lambda service, **kwargs: clients[service])
        self.session = Mock(return_value=SimpleNamespace(client=self.client))
        self.config = Mock()
        modules = {
            "boto3": SimpleNamespace(Session=self.session),
            "botocore": ModuleType("botocore"),
            "botocore.config": SimpleNamespace(Config=self.config),
            "botocore.exceptions": SimpleNamespace(BotoCoreError=_SDKError, ClientError=_SDKError),
        }
        self.enterContext(patch.dict(sys.modules, modules))
        self.sts.get_caller_identity.return_value = {"Account": _ACCOUNT}

    def test_exact_get_after_identity_returns_leaf_then_chain(self):
        calls = Mock()
        calls.attach_mock(self.client, "client")
        calls.attach_mock(self.sts.get_caller_identity, "identity")
        calls.attach_mock(self.acm.get_certificate, "get")
        self.acm.get_certificate.return_value = {
            "Certificate": self.pems[0],
            "CertificateChain": "".join(self.pems[1:]),
        }
        with (
            patch.object(sources, "MAX_BYTES", sum(map(len, self.pems))),
            patch.object(sources, "decode", wraps=sources.decode) as decode,
        ):
            self.assertEqual(sources.acm_certificate(_ARN, _PROFILE), self.certs)
            decode.assert_called_once_with("".join(self.pems).encode("ascii"), "pem")
        self.session.assert_called_once_with(profile_name=_PROFILE)
        opts = {"region_name": _REGION, "config": self.config.return_value}
        self.assertEqual(
            calls.mock_calls,
            [call.client("sts", **opts), call.identity(), call.client("acm", **opts),
             call.get(CertificateArn=_ARN)],
        )

    def test_chain_is_optional(self):
        self.acm.get_certificate.return_value = {"Certificate": self.pems[0]}
        self.assertEqual(sources.acm_certificate(_ARN, _PROFILE), self.certs[:1])

    def test_arn_and_explicit_profile_checked_even_without_sdk(self):
        invalid = (
            "",
            _ARN + "\n",
            _ARN + "/extra",
            _ARN.replace(":aws:", ":aws-cn:"),
            _ARN.replace(":acm:", ":iam:"),
            _ARN.replace(_REGION, ""),
            _ARN.replace(_REGION, "us-gov-west-1"),
            _ARN.replace(_REGION, "cn-north-1"),
            _ARN.replace(_REGION, "eu-west-3.invalid"),
            _ARN.replace(_ACCOUNT, "1"),
            _ARN.replace("certificate/", "certificate-authority/"),
            _ARN.replace(_ID, "*"),
            _ARN.replace(_ID, _ID.upper()),
            _ARN.replace(_ID, _ID.replace("-", "")),
        )
        with patch.dict(sys.modules, {"boto3": None}):
            for arn in invalid:
                with self.subTest(arn=arn), self.fails_with("invalid_acm_arn"):
                    sources.acm_certificate(arn, _PROFILE)
            for profile in (None, "", " ", "default", "DEFAULT", " reader", "a\nb"):
                with self.subTest(profile=profile), self.fails_with("invalid_aws_profile"):
                    sources.acm_certificate(_ARN, profile)
            with self.fails_with("aws_sdk_unavailable"):
                sources.acm_certificate(_ARN, _PROFILE)
        self.session.assert_not_called()

    def test_mismatch_stops_before_creating_acm_client(self):
        self.sts.get_caller_identity.return_value = {"Account": "000000000002"}
        with self.fails_with("aws_account_mismatch"):
            sources.acm_certificate(_ARN, _PROFILE)
        self.client.assert_called_once_with(
            "sts", region_name=_REGION, config=self.config.return_value
        )
        self.acm.get_certificate.assert_not_called()

    def test_sdk_failures_have_static_codes(self):
        self.sts.get_caller_identity.side_effect = _SDKError("test detail")
        with self.fails_with("aws_identity_failed"):
            sources.acm_certificate(_ARN, _PROFILE)
        self.acm.get_certificate.assert_not_called()
        self.sts.get_caller_identity.side_effect = None
        self.acm.get_certificate.side_effect = _SDKError("test detail")
        with self.fails_with("acm_get_failed"):
            sources.acm_certificate(_ARN, _PROFILE)

    def test_combined_size_checked_before_decode(self):
        self.acm.get_certificate.return_value = {
            "Certificate": "a" * 6,
            "CertificateChain": "b" * 5,
        }
        with patch.object(sources, "MAX_BYTES", 10), patch.object(sources, "decode") as decode:
            with self.fails_with("input_too_large"):
                sources.acm_certificate(_ARN, _PROFILE)
            decode.assert_not_called()

    def test_malformed_responses_are_rejected(self):
        responses = (
            None,
            {},
            {"Certificate": b"binary"},
            {"Certificate": "\u00e9"},
            {"Certificate": self.pems[0], "CertificateChain": None},
            {"Certificate": self.pems[0] + self.pems[1]},
        )
        for response in responses:
            self.acm.get_certificate.return_value = response
            with self.subTest(kind=type(response)), self.fails_with("invalid_acm_response"):
                sources.acm_certificate(_ARN, _PROFILE)
