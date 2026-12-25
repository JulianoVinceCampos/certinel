"""Verifica isolamento da publicação, repetibilidade do site e fronteiras da action."""

import json
from pathlib import Path

import pytest

from tools.build_web import ASSETS, build
from tools.gate_action import entrada
from tools.public_surface import FILES, public_bytes, verificar

ROOT = Path(__file__).resolve().parents[1]


def test_limite_da_superficie(tmp_path):
    for name in FILES:
        destino = tmp_path / name
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(public_bytes(ROOT, name))
    assert verificar(tmp_path) == len(FILES)
    (tmp_path / 'anexo.local').touch()
    with pytest.raises(ValueError):
        verificar(tmp_path)
    with pytest.raises(ValueError):
        public_bytes(tmp_path, 'anexo.local')


def test_dois_sites_iguais_sem_anexos(tmp_path):
    a, b = tmp_path / 'a', tmp_path / 'b'
    for pasta in (a, b):
        assert build(pasta, ROOT / 'web') == 56
        assert {p.name for p in pasta.iterdir()} == {*ASSETS, 'catalogo.json'}
    assert all((b / p.name).read_bytes() == p.read_bytes() for p in a.iterdir())
    assert len(json.loads((a / 'catalogo.json').read_bytes())['scenarios']) == 7
    with pytest.raises(ValueError):
        build(a, ROOT / 'web')


@pytest.mark.parametrize('rel', ['', '../a', '/var', 'C:/a', '//alvo/item', '\0'])
def test_action_recusa_destino_externo(tmp_path, rel):
    with pytest.raises(ValueError):
        entrada(tmp_path, rel)


def test_action_aceita_arquivo_local_explicito(tmp_path):
    alvo = tmp_path / 'entrada.pem'
    alvo.touch()
    assert entrada(tmp_path, 'entrada.pem') == alvo
