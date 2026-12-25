"""Gera os quatro arquivos estáticos depois de conferir o catálogo contra o gabarito."""

import argparse
import json
from pathlib import Path

from certinel.demo import build_catalog, verificar

ASSETS = ("index.html", "style.css", "app.js")


def build(out: Path, web: Path) -> int:
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise ValueError("Use um diretório de saída vazio e sem link simbólico.")
    catalogo = build_catalog()
    relatorio = verificar(catalogo)
    if not relatorio["ok"]:
        raise ValueError("O diagnóstico diverge do gabarito. O site não foi gerado.")
    arquivos = {name: (web / name).read_bytes() for name in ASSETS}
    arquivos["catalogo.json"] = (json.dumps(catalogo, ensure_ascii=False, separators=(",", ":"),
                                              allow_nan=False) + "\n").encode("utf-8")
    out.mkdir(parents=True, exist_ok=True)
    for name, conteudo in arquivos.items():
        with (out / name).open("xb") as destino:
            destino.write(conteudo)
    return relatorio['total']


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--out', type=Path, default=Path('_site'), help='diretório vazio de destino')
    args = cli.parse_args()
    count = build(args.out, Path(__file__).resolve().parents[1] / 'web')
    print(f'Site gerado: quatro arquivos, {count} diagnósticos conferidos.')


if __name__ == '__main__':
    main()
