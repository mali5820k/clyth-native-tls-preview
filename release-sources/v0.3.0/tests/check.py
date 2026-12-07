#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Muhammad H. Ali
# SPDX-License-Identifier: MIT
"""Verify a separately sealed release and exercise its local command."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    root=Path(__file__).resolve().parents[1]
    config=json.loads((root/"qualification-scope.json").read_bytes())
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--out",type=Path,default=root/".build/check")
    args=parser.parse_args()
    archive=args.archive.resolve()
    with archive.open("rb") as src:
        if hashlib.file_digest(src,"sha256").hexdigest()!=config["sha256"]:
            raise SystemExit("Archive SHA-256 differs from this release's qualification record")
    folder=Path(config["archive"]).name.removesuffix(".tar.gz")
    args.out.mkdir(exist_ok=True,parents=True)
    with tempfile.TemporaryDirectory(dir=args.out) as scratch, tarfile.open(archive) as bundle:
        work=Path(scratch)
        manifest=json.loads(bundle.extractfile(folder+"/manifest.json").read())
        if manifest!=json.loads((root/"manifest.json").read_bytes()):
            raise SystemExit("Embedded and public manifests differ")
        files=manifest['sha256']
        
        selected=['registry/bin/clythp', 'registry/libexec/clythp-core']
        for name,sha in files.items():
            path=PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts:raise ValueError(name)
            member=bundle.getmember(folder+"/"+str(path))
            if not member.isfile():raise ValueError("Expected file: "+name)
            data=bundle.extractfile(member).read()
            if digest(data)!=sha:raise ValueError("Digest mismatch: "+name)
            if name in selected:
                target=work/name
                target.parent.mkdir(exist_ok=True,parents=True)
                target.write_bytes(data)
                target.chmod(0o700)
        result=subprocess.run([work/selected[0],'--version'],check=True,capture_output=True,cwd=work,timeout=8,env=os.environ|{"HOME":str(work)})
        assert b"clythp" in result.stdout.lower(), result.stdout
    print(f"Verified {len(files)} archived files and the local {selected[0]} command")


if __name__=="__main__":
    main()
