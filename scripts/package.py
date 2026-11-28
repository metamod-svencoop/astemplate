"""Verify and package a complete installed x86 or x64 plugin payload."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

from upstream import git


def pe_exports(data, offset):
    optional = offset + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        export_dir_offset = optional + 96
    elif magic == 0x20B:
        export_dir_offset = optional + 112
    else:
        raise ValueError(f"Unsupported PE optional header magic: 0x{magic:x}")
    sections = optional + struct.unpack_from("<H", data, offset + 20)[0]
    count = struct.unpack_from("<H", data, offset + 6)[0]

    def file_offset(rva):
        for index in range(count):
            size, address, raw_size, raw_offset = struct.unpack_from("<IIII", data, sections + index * 40 + 8)
            if address <= rva < address + max(size, raw_size):
                return raw_offset + rva - address
        raise ValueError("Invalid PE export address")

    export_rva = struct.unpack_from("<I", data, export_dir_offset)[0]
    if export_rva == 0:
        return set()
    directory = file_offset(export_rva)
    name_count = struct.unpack_from("<I", data, directory + 24)[0]
    names = file_offset(struct.unpack_from("<I", data, directory + 32)[0])
    exports = set()
    for index in range(name_count):
        name = file_offset(struct.unpack_from("<I", data, names + index * 4)[0])
        exports.add(data[name:data.index(b"\0", name)].decode("ascii"))
    return exports


def verify(prefix, platform, arch):
    suffix = ".dll" if platform == "windows" else ".so"
    dlls = prefix / "addons/metamod/dlls"
    expected_pe_machine = 0x8664 if arch == "x64" else 0x14C
    expected_elf_class = b"\x7fELF\x02" if arch == "x64" else b"\x7fELF\x01"
    expected_elf_machine = 62 if arch == "x64" else 3
    for component in ("metamod", "asext", "astemplate"):
        library = dlls / (component + suffix)
        data = library.read_bytes()
        if platform == "windows":
            offset = struct.unpack_from("<I", data, 0x3C)[0]
            if (data[:2] != b"MZ" or data[offset:offset + 4] != b"PE\0\0"
                    or struct.unpack_from("<H", data, offset + 4)[0] != expected_pe_machine):
                raise ValueError(f"Not an {arch} PE library: {library}")
            pdb = dlls / (component + ".pdb")
            if not pdb.is_file() or not pdb.stat().st_size:
                raise ValueError(f"Missing PDB: {pdb}")
            exports = pe_exports(data, offset)
        elif data[:5] != expected_elf_class or struct.unpack_from("<H", data, 18)[0] != expected_elf_machine:
            raise ValueError(f"Not an {arch} ELF library: {library}")
        else:
            output = subprocess.run(["nm", "-D", "--defined-only", str(library)],
                                    check=True, capture_output=True, text=True).stdout
            exports = {line.split()[-1] for line in output.splitlines() if line.strip()}
        required = {"GetEntityAPI2"} if component == "metamod" else {"Meta_Query", "Meta_Attach", "Meta_Detach"}
        if not required <= exports or not {"GiveFnptrsToDll", "_GiveFnptrsToDll@8"} & exports:
            raise ValueError(f"Missing engine/Metamod entrypoints: {library}")
        if component == "asext" and not {"ASEXT_RegisterDocInitCallback", "ASEXT_RegisterScriptBuilderDefineCallback",
                                        "ASEXT_UnregisterScriptBuilderDefineCallback", "ASEXT_RegisterGlobalFunction",
                                        "ASEXT_CScriptBuilder_DefineWord"} <= exports:
            raise ValueError("ASExt is missing the template's required API exports")
    if arch == "x86":
        gamedata = prefix / "addons/metamod/gamedata/asext"
        catalogs = list(gamedata.rglob("*.json"))
        if not catalogs:
            raise ValueError("ASExt gamedata is missing")
        for catalog in catalogs:
            json.loads(catalog.read_text(encoding="utf-8"))
    for file in ("addons/metamod/plugins.ini.example", "scripts/plugins/astemplate.as", "README.md", "LICENSE", "THIRD_PARTY.md"):
        if not (prefix / file).is_file():
            raise ValueError(f"Missing installed file: {file}")


def copy_notices(root, build_tree, destination):
    sources = [("metamod", root / "metamod"), ("asext", root / "asext")]
    sources += [(path.name, path) for path in (build_tree / "_deps").glob("*-src")]
    for name, source in sources:
        for directory, folders, files in os.walk(source):
            folders[:] = [folder for folder in folders if folder not in (".git", "build", "__pycache__")]
            for file in files:
                if file.upper().startswith(("LICENSE", "COPYING", "COPYRIGHT", "NOTICE")):
                    path = Path(directory) / file
                    target = destination / name / path.relative_to(source)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, target)
    # Retain the legacy SDK's per-file license and engine exception verbatim.
    for relative in ("include/meta_api.h", "include/HLSDK/dlls/extdll.h"):
        target = destination / "metamod" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / "metamod" / relative, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", choices=["Debug", "Release"], required=True)
    parser.add_argument("--platform", choices=["windows", "linux"], required=True)
    parser.add_argument("--arch", choices=["x86", "x64"], default="x86")
    args = parser.parse_args()
    root = Path.cwd()
    prefix = root / "install" / args.arch / args.config
    verify(prefix, args.platform, args.arch)
    output = root / "build/packages"
    output.mkdir(parents=True, exist_ok=True)
    source = git(root, "rev-parse", "HEAD", check=False)
    metadata = {"repository": os.environ.get("GITHUB_REPOSITORY", "metamod-svencoop/astemplate"),
                "source_sha": source.stdout.strip() if source.returncode == 0 else None,
                "uncommitted": bool(git(root, "status", "--porcelain").stdout.strip()),
                "platform": args.platform, "arch": args.arch, "configuration": args.config,
                "components": {name: {"sha": git(root / name, "rev-parse", "HEAD").stdout.strip(),
                                      "url": git(root / name, "remote", "get-url", "origin").stdout.strip()}
                               for name in ("metamod", "asext")}}
    with tempfile.TemporaryDirectory(prefix="astemplate-package-") as temporary:
        stage = Path(temporary)
        shutil.copytree(prefix, stage / "build")
        copy_notices(root, root / "build" / args.arch / args.config, stage / "build/licenses")
        (stage / "build/dependencies.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
        name = f"astemplate-{args.platform}-{args.arch}-{args.config}"
        if args.platform == "windows":
            archive = output / (name + ".zip")
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as stream:
                for file in sorted((stage / "build").rglob("*")):
                    if file.is_file():
                        stream.write(file, file.relative_to(stage))
            with zipfile.ZipFile(archive) as stream:
                if stream.testzip() is not None:
                    raise ValueError("ZIP integrity check failed")
        else:
            archive = output / (name + ".tar.gz")
            with tarfile.open(archive, "w:gz") as stream:
                stream.add(stage / "build", arcname="build")
            with tarfile.open(archive) as stream:
                if not stream.getmember("build/addons/metamod/dlls/astemplate.so").isfile():
                    raise ValueError("Plugin missing from archive")
    print(f"Verified package: {archive}")


if __name__ == "__main__":
    main()
