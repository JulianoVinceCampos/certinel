"""Constrói cenários de laboratório em memória. Nenhum segredo sai no catálogo."""

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import NameOID

from .core import InputError, decode, evaluate

BASE = datetime(2030, 1, 15, 12, tzinfo=UTC)
OFFSETS = (0, 7, 30, 60)
POLICIES = (("padrao", "Operação", 30, 7), ("antecipada", "Planejamento", 60, 14))


@dataclass(frozen=True)
class Caso:
    id: str
    title: str
    format: str
    detail: str
    action: str
    inicio: int
    fim: int
    kind: str


CASOS = (
    Caso("pem-valido", "Certificado de referência", "PEM", "Certificado público com 180 dias de saldo na data base.", "Compare o saldo com os limites da política selecionada.", -30, 180, "pem"),
    Caso("pfx-ok", "Pacote de 45 dias: leitura confirmada", "PKCS#12", "O leitor abriu o pacote de teste e associou o certificado à chave. O saldo na data base é de 45 dias.", "Alterne entre Operação e Planejamento para ver a diferença de antecedência.", -10, 45, "pkcs12"),
    Caso("pfx-ilegivel", "Mesmo pacote: leitura recusada", "PKCS#12", "Neste ensaio controlado, o leitor recebe os mesmos bytes do caso anterior e outra senha. Sem abrir o pacote, não sabe as datas.", "Na operação, confira a origem do arquivo e a credencial fornecida pelo responsável. Um erro de leitura sozinho não distingue senha incorreta de arquivo inválido.", -10, 45, "pkcs12"),
    Caso("der-limite", "No limite crítico de sete dias", "DER", "Restam exatamente sete dias no início do ensaio. Os limites de alerta incluem o instante de igualdade.", "Avance sete dias para observar a mudança de próximo do vencimento para vencido.", -10, 7, "der"),
    Caso("p7b-aviso", "Certificado em pacote de distribuição", "PKCS#7", "O catálogo lê um certificado de um pacote público; não verifica a assinatura de uma mensagem.", "Confira a data limite de renovação e o prazo necessário para distribuir a substituição.", -30, 30, "pkcs7"),
    Caso("pem-futuro", "Certificado ainda não vigente", "PEM", "A emissão de laboratório só entra em vigor sete dias depois da data base.", "Confira o relógio e o início da validade antes de promover uma substituição.", 7, 90, "pem"),
    Caso("der-vencido", "Validade encerrada", "DER", "O certificado terminou sua vigência um dia antes da data base.", "Substitua o certificado por um vigente e repita a verificação local.", -90, -1, "der"),
)


def _emitir(caso: Caso):
    chave = ec.generate_private_key(ec.SECP256R1())
    sujeito = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{caso.id}.example.invalid")])
    cert = (
        x509.CertificateBuilder().subject_name(sujeito).issuer_name(sujeito)
        .public_key(chave.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(BASE + timedelta(days=caso.inicio))
        .not_valid_after(BASE + timedelta(days=caso.fim))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(chave, hashes.SHA256())
    )
    return chave, cert


def build_catalog() -> dict:
    """Projeta apenas os campos necessários à UI, sem bytes, hashes ou nomes do certificado."""
    result = {"schema": 1, "base_time": BASE.isoformat(), "offsets": list(OFFSETS),
              "policies": [dict(id=k, label=t, warning_days=w, critical_days=c)
                           for k, t, w, c in POLICIES], "scenarios": []}
    senha = secrets.token_urlsafe(32).encode("ascii")
    pfx = None
    for caso in CASOS:
        password = None
        if caso.id == "pfx-ilegivel":
            if pfx is None:
                raise RuntimeError("O cenário de comparação precisa do mesmo pacote anterior.")
            dados, password = pfx, b"diferente-" + senha
        else:
            chave, cert = _emitir(caso)
            if caso.kind == "pkcs12":
                password = senha
                dados = pfx = pkcs12.serialize_key_and_certificates(
                    b"laboratorio", chave, cert, None, serialization.BestAvailableEncryption(senha)
                )
            elif caso.kind == "pkcs7":
                dados = pkcs7.serialize_certificates([cert], serialization.Encoding.DER)
            else:
                enc = serialization.Encoding.PEM if caso.kind == "pem" else serialization.Encoding.DER
                dados = cert.public_bytes(enc)
        try:
            certificados = decode(dados, caso.kind, password)
        except InputError as exc:
            if caso.id != "pfx-ilegivel" or exc.code != "invalid_container":
                raise
            certificados = []
        samples = []
        for offset in OFFSETS:
            for policy, _, aviso, critico in POLICIES:
                if certificados:
                    registro = evaluate(certificados[0], BASE + timedelta(days=offset), aviso, critico)
                else:
                    registro = dict(status="error", reason="invalid_container", remaining_seconds=None,
                                    not_before=None, not_after=None)
                samples.append({"offset": offset, "policy": policy,
                                **{k: registro[k] for k in ("status", "reason", "remaining_seconds",
                                                            "not_before", "not_after")}})
        result["scenarios"].append(dict(id=caso.id, title=caso.title, format=caso.format,
                                        detail=caso.detail, action=caso.action, samples=samples))
    return result


# Gabarito independente do avaliador. Cada par representa Operação e Planejamento;
# cada coluna corresponde a uma das quatro datas. Compara motivo E estado.
_KEY = {"V": ("ok", "valid"), "A": ("warning", "expiring"), "C": ("critical", "expiring"),
        "X": ("critical", "expired"), "F": ("critical", "not_yet_valid"),
        "E": ("error", "invalid_container")}
_GABARITO = {"pem-valido": "VV VV VV VV", "pfx-ok": "VA VA AA XX",
             "pfx-ilegivel": "EE EE EE EE", "der-limite": "CC XX XX XX",
             "p7b-aviso": "AA AA XX XX", "pem-futuro": "FF VV VA AA", "der-vencido": "XX XX XX XX"}


def verificar(catalogo: dict) -> dict:
    """Compara as células por chave, sem depender da ordem de renderização."""
    checks = []
    por_id = {s['id']: s for s in catalogo['scenarios']}
    if set(por_id) != set(_GABARITO) or len(por_id) != len(catalogo['scenarios']):
        raise ValueError('Os cenários não correspondem ao conjunto esperado.')
    for sid, pares in _GABARITO.items():
        amostras = por_id[sid]['samples']
        indice = {(s['offset'], s['policy']): (s['status'], s['reason']) for s in amostras}
        if len(indice) != len(OFFSETS) * len(POLICIES) or len(indice) != len(amostras):
            raise ValueError('Matriz de amostras inválida.')
        for offset, par in zip(OFFSETS, pares.split(), strict=True):
            for (pid, *_), simbolo in zip(POLICIES, par, strict=True):
                checks.append(dict(id=f'{sid}:{offset}:{pid}', expected=_KEY[simbolo],
                                   actual=indice[offset, pid]))
    return dict(ok=all(c['actual'] == c['expected'] for c in checks), total=len(checks), checks=checks)


def run_demo() -> dict:
    """Exercita os formatos reais somente com material sintético e efêmero."""
    return verificar(build_catalog())
