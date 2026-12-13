"""Build and inspect the same gzip-compressed tar archive that Splunk installs."""
import argparse
import configparser
import gzip
import io
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APP_ID = "CiscoIQTA"
APP_FILES = (
    "LICENSE",
    "README.md",
    "README/inputs.conf.spec",
    "appserver/static/cisco_iq_setup.css",
    "appserver/static/cisco_iq_setup.js",
    "bin/cisco_iq.py",
    "default/app.conf",
    "default/inputs.conf",
    "default/props.conf",
    "default/savedsearches.conf",
    "default/web.conf",
    "default/data/ui/nav/default.xml",
    "default/data/ui/views/cisco_iq_collection_health.xml",
    "default/data/ui/views/cisco_iq_findings.xml",
    "default/data/ui/views/cisco_iq_inventory.xml",
    "default/data/ui/views/cisco_iq_lifecycle.xml",
    "default/data/ui/views/cisco_iq_setup.xml",
)
SECRET_PATTERNS = (
    re.compile(r"authorization\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/=-]{20,}", re.I),
    re.compile(r"""\b(?:api[_-]?key|api[_-]?token|clear_password)\s*[:=]\s*['"][A-Za-z0-9._~+/=-]{20,}['"]""", re.I),
)


def package_path():
    config = configparser.ConfigParser(interpolation=None)
    config.read(ROOT / "default" / "app.conf")
    app_id = config["package"]["id"]
    version = config["launcher"]["version"]
    if app_id != APP_ID or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", version):
        raise ValueError("unexpected app ID or version in default/app.conf")
    return ROOT / "dist" / f"{app_id}-{version}.spl"


def build_archive():
    files = {}
    directories = set()
    for name in APP_FILES:
        source = ROOT / name
        if not source.is_file() or source.resolve() != source:
            raise ValueError(f"missing or linked package source: {name}")
        data = source.read_bytes()
        if any(pattern.search(data.decode("utf-8")) for pattern in SECRET_PATTERNS):
            raise ValueError(f"possible embedded credential in {name}")
        member = PurePosixPath(APP_ID, name)
        files[str(member)] = data
        directories.update(str(path) for path in member.parents if path != PurePosixPath("."))

    output = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in sorted(directories):
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o755
                archive.addfile(entry)
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if name == f"{APP_ID}/bin/cisco_iq.py" else 0o644
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))

    output.seek(0)
    with tarfile.open(fileobj=output, mode="r:gz") as archive:
        members = archive.getmembers()
        if len(members) != len(directories) + len(files):
            raise ValueError("unexpected member count in archive")
        if {member.name for member in members if member.isdir()} != directories:
            raise ValueError("unexpected directory layout in archive")
        if {member.name for member in members if member.isfile()} != files.keys():
            raise ValueError("unexpected file entries in archive")
        for name, data in files.items():
            with archive.extractfile(name) as stream:
                if stream.read() != data:
                    raise ValueError(f"archived bytes differ for {name}")
        if archive.getmember(f"{APP_ID}/bin/cisco_iq.py").mode != 0o755:
            raise ValueError("packaged modular input is not executable")
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Save the verified archive under dist/")
    args = parser.parse_args()
    data = build_archive()
    print(f"package-check: {len(APP_FILES)} app files verified in the Splunk archive")
    if args.write:
        output = package_path()
        output.parent.mkdir(exist_ok=True)
        if not output.exists() or output.read_bytes() != data:
            with tempfile.TemporaryDirectory(dir=output.parent) as directory:
                staged = Path(directory) / output.name
                staged.write_bytes(data)
                staged.replace(output)
        print(output.relative_to(ROOT))


if __name__ == "__main__":
    main()
