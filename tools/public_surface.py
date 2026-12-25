"""Confere a lista exata de arquivos públicos e padrões comuns de publicação acidental."""

import re
import subprocess
from pathlib import Path

FILES = tuple(sorted('''
.dockerignore .editorconfig .gitattributes .gitignore
.github/CODEOWNERS .github/ISSUE_TEMPLATE/config.yml .github/ISSUE_TEMPLATE/falha.yml
.github/PULL_REQUEST_TEMPLATE.md .github/dependabot.yml
.github/workflows/ci.yml .github/workflows/pages.yml .github/workflows/release.yml
CHANGELOG.md CODE_OF_CONDUCT.md CONTRIBUTING.md Dockerfile LICENSE MANIFEST.in README.md SECURITY.md
action.yml compose.yaml deploy/nginx.conf docs/arquitetura.md docs/operacao.md pyproject.toml
src/certinel/__init__.py src/certinel/__main__.py src/certinel/cli.py src/certinel/core.py
src/certinel/demo.py src/certinel/sources.py tests/test_cli.py tests/test_core.py tests/test_demo.py
tests/test_sources.py tests/test_entrega.py tests/test_release.py tools/browser_smoke.py tools/build_web.py tools/gate_action.py
tools/public_surface.py tools/release_artifacts.py web/app.js web/index.html web/style.css
'''.split()))
_LOCAL = {'.git', '.pytest_cache', '.ruff_cache', '__pycache__', '.venv', '_site', 'build', 'dist'}
_SUSPEITO = re.compile(
    r'(?m)^-----BEGIN (?:RSA |EC |ENCRYPTED |OPENSSH )?PRIVATE KEY-----\s*\n[A-Za-z0-9+/=]{16}'
    r'|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,}|(?:AKIA|ASIA)[A-Z0-9]{16})\b'
    r'|(?i:[A-Z]:[\\/]Users[\\/][^\s]+|/hom[e]/[^/\s]+/|https?://[^/@\s]+:[^/@\s]+@)'
)


def public_bytes(root: Path, name: str) -> bytes:
    """Abre somente arquivo regular de texto explicitamente permitido, sem seguir links."""
    if name not in FILES:
        raise ValueError('Caminho fora do manifesto.')
    p = root
    for part in Path(name).parts:
        p = p / part
        if p.is_symlink() or getattr(p, 'is_junction', lambda: False)():
            raise ValueError(f'Link não permitido: {name}')
    if not p.is_file() or not p.resolve().is_relative_to(root.resolve()) or p.stat().st_size > 512_000:
        raise ValueError(f'Arquivo público ausente ou fora do limite: {name}')
    data = p.read_bytes()
    text = data.decode('utf-8')
    if '\0' in text or _SUSPEITO.search(text):
        raise ValueError(f'Conteúdo não permitido em {name}; valor omitido.')
    return data


def verificar(root: Path) -> int:
    if (root / '.git').exists():
        raw = subprocess.check_output(['git', 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], cwd=root)
        found = set(raw.decode('utf-8').strip('\0').split('\0'))
    else:
        def listar(pasta):
            for p in pasta.iterdir():
                if p.is_symlink():
                    yield p.relative_to(root).as_posix()
                elif p.is_dir():
                    if p.name not in _LOCAL and not p.name.endswith('.egg-info'):
                        yield from listar(p)
                elif p.name != '.coverage' and p.suffix != '.pyc':
                    yield p.relative_to(root).as_posix()
        found = set(listar(root))
    if found != set(FILES):
        raise ValueError(f'O manifesto diverge: {len(found - set(FILES))} arquivo(s) extra(s) e '
                         f'{len(set(FILES) - found)} ausente(s). A publicação foi bloqueada.')
    for name in FILES:
        public_bytes(root, name)
    return len(FILES)


if __name__ == '__main__':
    total = verificar(Path(__file__).resolve().parents[1])
    print(f'Superfície pública conferida: {total} arquivos de texto no manifesto.')
