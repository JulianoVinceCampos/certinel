"""Adaptador da action: só lê um caminho relativo ao checkout, sem senha ou rede de destino."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path, PureWindowsPath


def entrada(base: Path, nome: str) -> Path:
    rel = Path(nome)
    win = PureWindowsPath(nome)
    if not nome or rel.is_absolute() or win.drive or win.root or '..' in rel.parts or '\x00' in nome:
        raise ValueError('Informe um caminho relativo dentro do checkout.')
    alvo = base / rel
    if not alvo.resolve(strict=True).is_relative_to(base.resolve(strict=True)):
        raise ValueError('O arquivo não está dentro do checkout.')
    return alvo


def main() -> int:
    try:
        base = Path(os.environ['GITHUB_WORKSPACE']).resolve(strict=True)
        alvo = entrada(base, os.environ['CERTINEL_ENTRADA'])
        projeto = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='certinel-', dir=os.environ['RUNNER_TEMP']) as pasta:
            subprocess.run([sys.executable, '-m', 'venv', pasta], check=True)
            py = str(Path(pasta) / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python'))
            subprocess.run([py, '-m', 'pip', '--isolated', '--disable-pip-version-check', 'install',
                            '--no-input', '--only-binary=:all:', '--index-url', 'https://pypi.org/simple',
                            str(projeto)], check=True, cwd=pasta)
            return subprocess.run([py, '-I', '-m', 'certinel', 'check', str(alvo), '--format', 'json'],
                                  check=False, cwd=pasta).returncode
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError):
        print('Não foi possível preparar o gate local.', file=sys.stderr)
        return 3


if __name__ == '__main__':
    raise SystemExit(main())
