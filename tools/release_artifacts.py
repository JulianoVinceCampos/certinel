"""Confere o wheel e o sdist do certinel antes de gravar o arquivo SHA256SUMS."""

import argparse
import csv
import hashlib
import io
import re
import stat
import tarfile
import tomllib
import zipfile
from email.parser import BytesHeaderParser
from pathlib import Path, PurePosixPath

if __package__:
    from .public_surface import FILES, public_bytes
else:
    from public_surface import FILES, public_bytes

RELEASE_TAG = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
_VERSION = r"[A-Za-z0-9][A-Za-z0-9.!+]*"
_WHEEL_REQUIRED = {"METADATA", "WHEEL", "RECORD"}
_WHEEL_INFO = _WHEEL_REQUIRED | {"entry_points.txt", "top_level.txt", "licenses/LICENSE"}
_SDIST_INFO = {"PKG-INFO", "setup.cfg"} | {
    f"src/certinel.egg-info/{name}"
    for name in ("PKG-INFO", "SOURCES.txt", "dependency_links.txt", "entry_points.txt",
                 "requires.txt", "top_level.txt")
}
_SDIST_FILES = frozenset(FILES) | _SDIST_INFO
_MAX_TEXT_BYTES = 512_000


def project_version(raw: bytes) -> str:
    project = tomllib.loads(raw.decode("utf-8")).get("project", {})
    version = project.get("version") if isinstance(project, dict) else None
    if not isinstance(version, str) or not re.fullmatch(_VERSION, version) or project.get("name") != "certinel":
        raise ValueError("O projeto deve se chamar certinel e ter versão estática.")
    return version


def check_metadata(raw: bytes, version: str, filename: str) -> None:
    headers = BytesHeaderParser().parsebytes(raw)
    if headers.get_all("Name") != ["certinel"] or headers.get_all("Version") != [version]:
        raise ValueError(f"Nome ou versão do projeto incorretos em {filename}.")


def _check_local(path: Path, *, directory: bool = False) -> None:
    info = path.lstat()
    junction = getattr(info, "st_reparse_tag", None) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)
    if directory:
        if junction or not stat.S_ISDIR(info.st_mode):
            raise ValueError("O diretório informado não pode ser um link.")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("A publicação aceita apenas arquivos regulares, sem links.")


def _source_bytes(root: Path, name: str) -> bytes:
    if name not in FILES:
        raise ValueError("Arquivo de origem fora do manifesto público.")
    path = root
    for part in PurePosixPath(name).parts[:-1]:
        path /= part
        _check_local(path, directory=True)
    _check_local(root / name)
    return public_bytes(root, name)


def _wheel_members(archive: zipfile.ZipFile, allowed: set[str]) -> set[str]:
    seen = set()
    for member in archive.infolist():
        # O zipfile pode normalizar barras no Windows e truncar o nome no primeiro NUL.
        name = member.orig_filename
        if name != member.filename or name not in allowed or name in seen:
            raise ValueError("O wheel contém um caminho inesperado ou duplicado.")
        kind = stat.S_IFMT(member.external_attr >> 16)
        if kind not in (0, stat.S_IFREG) or member.external_attr & (0x10 | 0x400):
            raise ValueError("O wheel contém um link ou outra entrada que não é arquivo regular.")
        if not 0 <= member.file_size <= _MAX_TEXT_BYTES:
            raise ValueError(f"Arquivo do wheel fora do limite de tamanho: {name}")
        seen.add(name)
    return seen


def _sdist_members(archive: tarfile.TarFile, prefix: str) -> dict[str, tarfile.TarInfo]:
    allowed = {f"{prefix}/{name}" for name in _SDIST_FILES}
    parents = {str(p) for name in allowed for p in PurePosixPath(name).parents} - {"."}
    files = {}
    directories = set()
    for member in archive:
        name = member.name
        if name in files or name in directories or member.linkname:
            raise ValueError("O sdist contém um caminho duplicado ou um link.")
        if member.isdir() and name in parents and member.size == 0:
            directories.add(name)
        elif (name in allowed and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
              and member.sparse is None and 0 <= member.size <= _MAX_TEXT_BYTES):
            files[name] = member
        else:
            raise ValueError("O sdist contém um caminho, tipo ou tamanho de entrada não permitido.")
    return files


def _read_tar(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError("Arquivo ausente no sdist.")
    with stream:
        return stream.read()


def tar_bytes(archive: tarfile.TarFile, name: str) -> bytes:
    """Lê um arquivo publicável pelo nome completo após conferir o índice do sdist."""
    prefix, _, relative = name.partition("/")
    if not re.fullmatch(rf"certinel-{_VERSION}", prefix) or relative not in _SDIST_FILES:
        raise ValueError("Caminho não publicável no sdist.")
    member = _sdist_members(archive, prefix).get(name)
    if member is None:
        raise ValueError(f"Arquivo ausente no sdist: {name}")
    return _read_tar(archive, member)


def _check_wheel(archive: zipfile.ZipFile, root: Path, prefix: str, version: str,
                 modules: dict[str, bytes]) -> None:
    info = f"{prefix}.dist-info/"
    allowed = modules.keys() | {info + name for name in _WHEEL_INFO}
    found = _wheel_members(archive, allowed)
    if not modules.keys() <= found or not {info + name for name in _WHEEL_REQUIRED} <= found:
        raise ValueError("Faltam módulos ou metadados obrigatórios no wheel.")
    for name in sorted(found):
        data = archive.read(name)
        if name in modules and data != modules[name]:
            raise ValueError(f"O módulo do wheel difere da origem: {name}")
        if name == info + "licenses/LICENSE" and data != _source_bytes(root, "LICENSE"):
            raise ValueError("A licença do wheel difere do arquivo LICENSE da origem.")
        if name == info + "METADATA":
            check_metadata(data, version, name)
        if name == info + "RECORD":
            rows = csv.reader(io.StringIO(data.decode("utf-8"), newline=""), strict=True)
            if any(len(row) != 3 or row[0] not in found for row in rows):
                raise ValueError("O RECORD faz referência a um arquivo fora do wheel ou é inválido.")


def _check_sdist(archive: tarfile.TarFile, root: Path, prefix: str, version: str,
                 modules: dict[str, bytes], pyproject: bytes) -> None:
    members = _sdist_members(archive, prefix)
    required = {"PKG-INFO", "pyproject.toml"} | {f"src/{name}" for name in modules}
    if not {f"{prefix}/{name}" for name in required} <= members.keys():
        raise ValueError("Faltam módulos, pyproject.toml ou PKG-INFO no sdist.")
    for path, member in members.items():
        name = path.removeprefix(prefix + "/")
        data = _read_tar(archive, member)
        if name in ("PKG-INFO", "src/certinel.egg-info/PKG-INFO"):
            check_metadata(data, version, name)
        elif name == "src/certinel.egg-info/SOURCES.txt":
            if any(line not in _SDIST_FILES for line in data.decode("utf-8").splitlines()):
                raise ValueError("O SOURCES.txt faz referência a um arquivo não publicável.")
        elif name in FILES:
            if name == "pyproject.toml":
                source = pyproject
            elif name.startswith("src/") and name[4:] in modules:
                source = modules[name[4:]]
            else:
                source = _source_bytes(root, name)
            if data != source:
                raise ValueError(f"O arquivo do sdist difere da origem: {name}")


def verify(dist: Path, root: Path, tag: str = "") -> str:
    for directory in (root, dist):
        for path in (*reversed(directory.parents), directory):
            _check_local(path, directory=True)
    pyproject = _source_bytes(root, "pyproject.toml")
    version = project_version(pyproject)
    if tag and (not RELEASE_TAG.fullmatch(tag) or tag != f"v{version}"):
        raise ValueError(f"A tag da versão deve ser v{version}.")

    prefix = f"certinel-{version}"
    wheel_tags = r"(?:[0-9][A-Za-z0-9_]*-)?[\w.]+-[\w.]+-[\w.]+\.whl"
    names = [p.name for p in dist.iterdir()]
    wheels = [name for name in names if re.fullmatch(rf"{re.escape(prefix)}-{wheel_tags}", name, re.ASCII)]
    if len(names) != 2 or len(wheels) != 1 or f"{prefix}.tar.gz" not in names:
        raise ValueError("O diretório deve conter apenas o wheel e o sdist da versão informada.")
    wheel, sdist = dist / wheels[0], dist / f"{prefix}.tar.gz"
    for path in (wheel, sdist):
        _check_local(path)
    modules = {
        name.removeprefix("src/"): _source_bytes(root, name) for name in FILES
        if name.startswith("src/certinel/") and name.endswith(".py")
    }
    if not modules:
        raise ValueError("Não há módulos Python do certinel no manifesto público.")

    with wheel.open("rb") as wheel_file, sdist.open("rb") as sdist_file:
        with zipfile.ZipFile(wheel_file) as whl:
            _check_wheel(whl, root, prefix, version, modules)
        with tarfile.open(fileobj=sdist_file, mode="r:gz") as tar:
            _check_sdist(tar, root, prefix, version, modules, pyproject)
        lines = []
        for path, stream in sorted(((wheel, wheel_file), (sdist, sdist_file))):
            stream.seek(0)
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            lines.append(f"{digest}  {path.name}\n")
    manifest = "".join(lines).encode("ascii")
    with (dist / "SHA256SUMS").open("xb") as output:
        output.write(manifest)
    return hashlib.sha256(manifest).hexdigest()


class _Ajuda(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix or "Uso: ")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=_Ajuda, add_help=False)
    posicionais = parser.add_argument_group("Argumentos posicionais")
    posicionais.add_argument("dist", type=Path, help="diretório contendo apenas o wheel e o sdist")
    opcoes = parser.add_argument_group("Opções")
    opcoes.add_argument("-h", "--help", action="help", help="mostra esta ajuda e encerra")
    opcoes.add_argument("--tag", default="", help="exige também a tag indicada para a versão estável")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    print(f"manifest_sha256={verify(args.dist, root, args.tag)}")


if __name__ == "__main__":
    main()
