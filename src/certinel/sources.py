"""Lê certificados públicos de uma única fonte TLS ou ACM escolhida explicitamente."""

import re
import socket
import ssl
from ipaddress import ip_address

from cryptography import x509

from .core import MAX_BYTES, InputError, decode

_TIMEOUT = 4.0
_DNS_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
# Aceita apenas a partição comercial. Valida a sintaxe da região sem consultar um catálogo.
_ACM_ARN = re.compile(
    r"arn:aws:acm:(?P<region>(?:af|ap|ca|eu|il|me|mx|sa|us)-"
    r"(?:central|east|west|(?:north|south)(?:east|west)?)-[1-9][0-9]?):"
    r"(?P<account>[0-9]{12}):certificate/"
    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
)


def _peer_name(host: str) -> str:
    if not isinstance(host, str) or not host.isascii() or len(host) > 254 or "%" in host:
        raise InputError("invalid_tls_host")
    name = host.removesuffix(".")
    try:
        address = ip_address(name)
    except ValueError:
        if len(name) <= 253 and all(_DNS_LABEL.fullmatch(label) for label in name.split(".")):
            return name
    else:
        if not address.is_unspecified and (address.version == 4 or name == host):
            return name
    raise InputError("invalid_tls_host")


def verified_tls(host: str, port: int, ca_file: str | None = None) -> list[x509.Certificate]:
    """Retorna o certificado folha verificado de um IP ou nome DNS ASCII (IDNs usam A-labels).

    A conexão usa apenas o primeiro endereço retornado pelo resolvedor. O tempo limite do
    socket vale para a conexão e a negociação TLS. A resolução de nomes usa o limite do sistema.
    """
    name = _peer_name(host)
    if type(port) is not int or not 1 <= port <= 65535:
        raise InputError("invalid_tls_port")
    if ca_file is not None and (not isinstance(ca_file, str) or not ca_file or "\0" in ca_file):
        raise InputError("invalid_ca_file")
    try:
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    except (OSError, ValueError):
        raise InputError("tls_trust_setup_failed") from None

    try:
        peers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        if not peers:
            raise InputError("tls_connection_failed")
        family, kind, proto, _, endpoint = peers[0]
        with socket.socket(family, kind, proto) as raw:
            raw.settimeout(_TIMEOUT)
            raw.connect(endpoint)
            with context.wrap_socket(raw, server_hostname=name) as tls:
                der = tls.getpeercert(binary_form=True)
    except ssl.SSLError:
        # Se a negociação TLS falhar, nenhum certificado será retornado ou inspecionado.
        raise InputError("tls_error") from None
    except OSError:
        raise InputError("tls_connection_failed") from None

    if not der:
        raise InputError("tls_missing_certificate")
    if len(der) > MAX_BYTES:
        raise InputError("input_too_large")
    return decode(der, "der")


def _acm_certificates(response: object) -> list[x509.Certificate]:
    if not isinstance(response, dict):
        raise InputError("invalid_acm_response")
    leaf = response.get("Certificate")
    chain = response.get("CertificateChain", "")
    if not isinstance(leaf, str) or not leaf or not isinstance(chain, str):
        raise InputError("invalid_acm_response")
    # PEM usa ASCII. Confere o tamanho total dos campos antes de copiar ou analisar qualquer um.
    if len(leaf) + len(chain) > MAX_BYTES:
        raise InputError("input_too_large")
    if not leaf.isascii() or not chain.isascii():
        raise InputError("invalid_acm_response")
    # Confere se o primeiro campo contém o certificado folha inteiro. Decodifica o conjunto
    # de uma vez para que o limite de certificados se aplique à folha e à cadeia juntas.
    end = "-----END CERTIFICATE-----"
    leaf = leaf.rstrip(" \t\r\n")
    if not leaf.endswith(end) or leaf.count(end) != 1:
        raise InputError("invalid_acm_response")
    if chain:
        if len(leaf) + 1 + len(chain) > MAX_BYTES:
            raise InputError("input_too_large")
        leaf = f"{leaf}\n{chain}"
    return decode(leaf.encode("ascii"), "pem")


def acm_certificate(arn: str, profile: str) -> list[x509.Certificate]:
    """Lê um certificado do ACM na partição comercial com um perfil nomeado da conta do ARN."""
    match = _ACM_ARN.fullmatch(arn) if isinstance(arn, str) else None
    if match is None:
        raise InputError("invalid_acm_arn")
    if (
        not isinstance(profile, str)
        or not profile.isprintable()
        or not profile.strip()
        or profile.strip() != profile
        or profile.casefold() == "default"
    ):
        raise InputError("invalid_aws_profile")
    region, account = match.group("region", "account")

    try:
        import boto3
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError

        config = Config(
            connect_timeout=_TIMEOUT,
            read_timeout=_TIMEOUT,
            retries={"total_max_attempts": 1},
            ignore_configured_endpoint_urls=True,
        )
    except (ImportError, TypeError):
        raise InputError("aws_sdk_unavailable") from None

    try:
        session = boto3.Session(profile_name=profile)
        sts = session.client("sts", region_name=region, config=config)
        identity = sts.get_caller_identity()
    except (BotoCoreError, ClientError, OSError, ValueError):
        raise InputError("aws_identity_failed") from None
    if not isinstance(identity, dict) or identity.get("Account") != account:
        raise InputError("aws_account_mismatch")

    try:
        acm = session.client("acm", region_name=region, config=config)
        response = acm.get_certificate(CertificateArn=arn)
    except (BotoCoreError, ClientError, OSError, ValueError):
        raise InputError("acm_get_failed") from None
    return _acm_certificates(response)
