"""Confere a publicação com um checkout, um wheel e um sdist sintéticos e descartáveis."""

import hashlib
import io
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from base64 import urlsafe_b64encode
from pathlib import Path, PurePosixPath

from tools.public_surface import FILES
from tools.release_artifacts import tar_bytes, verify

PREFIX = "certinel-1.2.3"
INFO = f"{PREFIX}.dist-info/"
EGG = "src/certinel.egg-info/"
MODULE = "certinel/core.py"
METADATA = b"Metadata-Version: 2.4\nName: certinel\nVersion: 1.2.3\n\n"


class PublicacaoTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.whl = self.dist / f"{PREFIX}-py3-none-any.whl"
        self.tgz = self.dist / f"{PREFIX}.tar.gz"
        self.sums = self.dist / "SHA256SUMS"
        fontes = {name: b"def main():\n    pass\n" for name in FILES
                  if name.startswith("src/certinel/") and name.endswith(".py")}
        self.wheel = {name.removeprefix("src/"): data for name, data in fontes.items()}
        fontes.update({
            "pyproject.toml": b'[project]\nname = "certinel"\nversion = "1.2.3"\n',
            "README.md": b"# Certinel\n",
            "LICENSE": b"Licenca de teste\n",
        })
        for name, data in fontes.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        entry_points = b"[console_scripts]\ncertinel = certinel.cli:main\n"
        self.wheel.update({
            INFO + "METADATA": METADATA,
            INFO + "WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
            INFO + "entry_points.txt": entry_points,
            INFO + "top_level.txt": b"certinel\n",
            INFO + "licenses/LICENSE": fontes["LICENSE"],
        })
        record = []
        for name, data in self.wheel.items():
            digest = urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            record.append(f"{name},sha256={digest},{len(data)}\n")
        self.wheel[INFO + "RECORD"] = ("".join(record) + f"{INFO}RECORD,,\n").encode("ascii")
        self.sdist = {
            **fontes, "PKG-INFO": METADATA, "setup.cfg": b"[egg_info]\ntag_build =\ntag_date = 0\n",
            EGG + "PKG-INFO": METADATA, EGG + "dependency_links.txt": b"\n",
            EGG + "entry_points.txt": entry_points, EGG + "requires.txt": b"",
            EGG + "top_level.txt": b"certinel\n",
        }
        self.sdist[EGG + "SOURCES.txt"] = "\n".join(sorted(self.sdist)).encode("ascii")

    def empacotar(self, *, zip_extra=(), tar_extra=()):
        with zipfile.ZipFile(self.whl, "w") as whl:
            for name, data in [*self.wheel.items(), *zip_extra]:
                whl.writestr(name, data)
        with tarfile.open(self.tgz, "w:gz") as tar:
            dirs = {p for name in self.sdist for p in PurePosixPath(PREFIX, name).parents}
            for path in sorted(dirs - {PurePosixPath(".")}):
                member = tarfile.TarInfo(str(path))
                member.type = tarfile.DIRTYPE
                tar.addfile(member)
            for name, data in self.sdist.items():
                member = tarfile.TarInfo(f"{PREFIX}/{name}")
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            for member in tar_extra:
                tar.addfile(member)

    def rejeita(self, tag=""):
        with self.assertRaises(ValueError):
            verify(self.dist, self.root, tag)
        self.assertFalse(self.sums.exists())

    def manifesto_esperado(self):
        return b"".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n".encode("ascii")
            for path in sorted((self.whl, self.tgz))
        )

    def test_pacotes_e_digest(self):
        self.empacotar()
        manifesto = self.manifesto_esperado()
        self.assertEqual(verify(self.dist, self.root, "v1.2.3"), hashlib.sha256(manifesto).hexdigest())
        self.assertEqual(self.sums.read_bytes(), manifesto)

    def test_chamada_direta(self):
        tools = self.root / "tools"
        tools.mkdir()
        for name in ("release_artifacts.py", "public_surface.py"):
            shutil.copyfile(Path(__file__).resolve().parents[1] / "tools" / name, tools / name)
        self.empacotar()
        result = subprocess.run(
            [sys.executable, "-E", "-B", "tools/release_artifacts.py", "dist", "--tag", "v1.2.3"],
            cwd=self.root, capture_output=True, text=True, check=True,
        )
        digest = hashlib.sha256(self.manifesto_esperado()).hexdigest()
        self.assertEqual(result.stdout, f"manifest_sha256={digest}\n")

    def test_wheel_recusa_extras_e_duplicados(self):
        (self.root / "src/certinel/local.py").write_bytes(b"# teste\n")
        for name in ("certinel/local.py", "certinel/../certinel/core.py", "/certinel/core.py",
                     "certinel\\core.py", "C:/certinel/core.py", INFO + "saida.log",
                     INFO + "licenses/outro.txt", MODULE):
            with self.subTest(name=name), warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
                self.empacotar(zip_extra=[(name, b"")])
                self.rejeita()

    def test_wheel_recusa_links_e_tipos_especiais_sob_nome_aprovado(self):
        data = self.wheel.pop(MODULE)
        for attr in (stat.S_IFLNK << 16, stat.S_IFIFO << 16, stat.S_IFDIR << 16, 0x400):
            with self.subTest(attr=attr):
                member = zipfile.ZipInfo(MODULE)
                member.external_attr = attr
                self.empacotar(zip_extra=[(member, data)])
                self.rejeita()

    def test_sdist_recusa_extras_caminhos_e_duplicados(self):
        for name in (f"{PREFIX}/saida.log", f"{PREFIX}/{EGG}local.txt", f"{PREFIX}/../README.md",
                     f"{PREFIX}/./README.md", f"{PREFIX}//README.md", f"{PREFIX}\\README.md",
                     f"/{PREFIX}/README.md", "C:/README.md", "README.md", f"{PREFIX}/README.md"):
            with self.subTest(name=name):
                self.empacotar(tar_extra=[tarfile.TarInfo(name)])
                self.rejeita()
        for name in (f"{PREFIX}/pasta-local", f"{PREFIX}/src"):
            with self.subTest(diretorio=name):
                member = tarfile.TarInfo(name)
                member.type = tarfile.DIRTYPE
                self.empacotar(tar_extra=[member])
                self.rejeita()

    def test_sdist_recusa_links_e_tipos_especiais_sob_nome_aprovado(self):
        del self.sdist["README.md"]
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CONTTYPE):
            with self.subTest(tipo=kind):
                member = tarfile.TarInfo(f"{PREFIX}/README.md")
                member.type = kind
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    member.linkname = "LICENSE"
                self.empacotar(tar_extra=[member])
                self.rejeita()

    def test_recusa_bytes_divergentes_e_indices_com_caminho_local(self):
        for package, name, data in (
            (self.wheel, MODULE, b"# alterado"), (self.sdist, "src/" + MODULE, b"# alterado"),
            (self.wheel, INFO + "licenses/LICENSE", b"outra licenca"), (self.sdist, "README.md", b"log"),
            (self.sdist, "pyproject.toml", self.sdist["pyproject.toml"] + b"# local\n"),
            (self.wheel, INFO + "METADATA", METADATA.replace(b"1.2.3", b"1.2.4")),
            (self.sdist, "PKG-INFO", METADATA.replace(b"certinel", b"outro")),
            (self.wheel, INFO + "RECORD", b"saida.log,,\n"), (self.sdist, EGG + "SOURCES.txt", b"saida.log\n"),
        ):
            with self.subTest(name=name):
                original = package[name]
                package[name] = data
                self.empacotar()
                self.rejeita()
                package[name] = original

    def test_recusa_ausencias_e_tag_divergente(self):
        self.empacotar()
        self.rejeita("v1.2.4")
        for package, name in ((self.wheel, MODULE), (self.wheel, INFO + "WHEEL"),
                              (self.sdist, "src/" + MODULE), (self.sdist, "PKG-INFO")):
            with self.subTest(name=name):
                data = package.pop(name)
                self.empacotar()
                self.rejeita()
                package[name] = data

    def test_leitores_recusam_log(self):
        log = f"{PREFIX}/saida.log"
        self.empacotar(tar_extra=[tarfile.TarInfo(log)])
        with tarfile.open(self.tgz) as tar, self.assertRaises(ValueError):
            tar_bytes(tar, log)
        self.empacotar()
        (self.dist / "saida.log").write_bytes(b"somente para o teste")
        self.rejeita()

    def test_recusa_artefato_com_link_fisico(self):
        self.empacotar()
        (self.root / "copia-local").hardlink_to(self.whl)
        self.rejeita()
