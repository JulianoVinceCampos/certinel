"""Testa o produto da demonstração e o bloqueio de uma compilação inconsistente."""

from copy import deepcopy

import pytest

from certinel.demo import build_catalog, verificar


@pytest.fixture(scope='module')
def catalogo():
    return build_catalog()


def test_gabarito(catalogo):
    r = verificar(catalogo)
    assert r['ok'] and r['total'] == 56
    assert len(set(c['id'] for c in r['checks'])) == 56


def test_erro_nao_herda_datas_do_certificado(catalogo):
    indisponivel = next(s for s in catalogo['scenarios'] if s['id'] == 'pfx-ilegivel')
    assert all(c['not_before'] is c['not_after'] is c['remaining_seconds'] is None
               for c in indisponivel['samples'])


def test_catalogo_deterministico_apesar_das_chaves_efemeras(catalogo):
    assert build_catalog() == catalogo


def test_estado_ou_motivo_errado_faz_falhar(catalogo):
    alterado = deepcopy(catalogo)
    alterado['scenarios'][0]['samples'][0]['reason'] = 'expired'
    assert not verificar(alterado)['ok']


def test_celula_duplicada_e_rejeitada(catalogo):
    alterado = deepcopy(catalogo)
    alterado['scenarios'][0]['samples'].append(alterado['scenarios'][0]['samples'][0])
    with pytest.raises(ValueError):
        verificar(alterado)


def test_catalogo_so_contem_campos_publicos(catalogo):
    for c in catalogo['scenarios']:
        assert set(c) == {'id', 'title', 'format', 'detail', 'action', 'samples'}
        for r in c['samples']:
            assert set(r) == {'offset', 'policy', 'status', 'reason', 'remaining_seconds', 'not_before', 'not_after'}
