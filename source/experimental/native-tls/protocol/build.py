#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
# SPDX-License-Identifier: MIT
"""Build isolated TLS candidates using the release compiler and immutable package sources."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PKG = ROOT / "packages/incubator"

def run(command):
    subprocess.run(command, check=True)

def build(out, x509_source=None, certificate_patch=None, p256=False):
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sources = out / "source"
    sources.mkdir(exist_ok=True)
    compiler = ROOT / "dist/clythc"
    modules = {}
    closure = {
        "sha256": (), "tlskeys": ("sha256",), "aesgcm": (), "tlsrecords": ("aesgcm","sha256","tlskeys"),
        "x25519": (), "x509": ("sha256",),
        "tlsclient": ("sha256","tlskeys","aesgcm","tlsrecords","x25519","x509"),
    }
    if p256:
        if not certificate_patch:
            raise ValueError("P-256 integration uses the extended certificate profile")
        closure={"p256":(),**closure}
        closure["tlsclient"]=(*closure["tlsclient"],"p256")
    closure["tlsio"] = (*closure["tlsclient"],"tlsclient")
    closure["tlsserver"] = closure["tlsio"]
    for module in ("tlsclient","tlsrecords","tlsserver"):
        src = PKG / module
        dst = sources / module
        dst.mkdir(exist_ok=True)
        for f in ["sources.txt", *src.joinpath("sources.txt").read_text().splitlines()]:
            shutil.copy2(src / f, dst / f)
            notices = src / (f + ".licenses.json")
            if notices.exists():
                shutil.copy2(notices, dst / notices.name)
    for name in ("retry.clyth", "ticket.clyth"):
        shutil.copy2(HERE/name,sources/"tlsclient"/name)
        with (sources/"tlsclient/sources.txt").open("a") as manifest:
            manifest.write(name+"\n")
    records=sources/"tlsrecords"
    shutil.copy2(records/"record.clyth",records/"suite.clyth")
    with (records/"sources.txt").open("a") as manifest:
        manifest.write("suite.clyth\n")
    for patch in sorted(HERE.glob("*.patch")):
        subprocess.run(["patch","--batch","--fuzz=0","-p1","-i",patch],cwd=sources,check=True)
    if certificate_patch:
        subprocess.run(["patch","--batch","--fuzz=0","-p1","-i",certificate_patch.resolve()],cwd=sources,check=True)
    if p256:
        subprocess.run(["patch","--batch","--fuzz=0","-p1","-i",HERE/"pki/groups.patch"],cwd=sources,check=True)
    for module,deps in closure.items():
        src = PKG / module
        if module=="p256":
            src=HERE.parent/"p256"
        elif module in ("tlsclient","tlsrecords","tlsserver"):
            src = sources / module
        elif module=="aesgcm":
            src = HERE.parent / "record"
        elif module=="x509" and x509_source:
            src = x509_source.resolve()
        target = out / (module+".cmod")
        flags = [v for dep in deps for v in ("--module",f"{dep}={modules[dep]}")]
        run([compiler,"build-module",src,"--name",module,*flags,"-o",target])
        modules[module] = target
    flags=[v for module in (*closure["tlsclient"],"tlsclient") for v in ("--module",f"{module}={modules[module]}")]
    run([compiler, "build", PKG/"tlsclient/tests/peer.clyth",*flags,"-o",out/"peer"])
    return modules

if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--x509-source",type=Path)
    parser.add_argument("--certificate-patch",type=Path)
    parser.add_argument("--p256",action="store_true")
    args=parser.parse_args()
    build(args.out,args.x509_source,args.certificate_patch,args.p256)
