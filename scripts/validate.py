#!/usr/bin/env python3
"""Validate lid-extension.yaml and the integrations it lists against the JSON Schemas in schemas/.

Also checks that every `source:` file exists and stays inside the repo.
"""
import json
import pathlib
import re
import sys

import jsonschema
import yaml

here = pathlib.Path(__file__).resolve().parent.parent
# An optional argument names another extension directory (the tests use it).
root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else here
errors = []


def load_schema(name):
    return json.loads((here / "schemas" / name).read_text())


def check(doc, schema, label):
    for e in jsonschema.Draft202012Validator(schema).iter_errors(doc):
        where = "/".join(str(p) for p in e.absolute_path) or "(root)"
        errors.append(f"{label}: {where}: {e.message}")


def json_ok(v):
    """A probe argument: a JSON value of depth at most 3 and at most 1 KiB."""
    def d(x):
        if isinstance(x, list):
            return 1 + max((d(i) for i in x), default=0)
        if isinstance(x, dict):
            return 1 + max((d(i) for i in x.values()), default=0)
        return 0
    return d(v) <= 3 and len(json.dumps(v).encode()) <= 1024


def check_extra(doc, label):
    """What the vendored schema does not say about an `mcp` entry's `meta` and `probe` (epic 117,
    AI23 and AI30): they are for http servers with a credential, and a probe argument is at most
    3 deep and 1 KiB serialized (a schema can't express the depth or the bytes)."""
    for m in doc.get("mcp", []):
        meta, probe = m.get("meta"), m.get("probe")
        where = f"{label}: mcp/{m.get('name')}"
        if (meta is not None or probe is not None) and m.get("transport") != "http":
            errors.append(f"{where}: meta and probe are for http servers only")
        if probe is not None and "credential" not in m:
            errors.append(f"{where}: probe needs a credential")
        args = probe.get("arguments", {}) if isinstance(probe, dict) else {}
        if isinstance(args, dict) and not all(json_ok(v) for v in args.values()):
            errors.append(f"{where}: probe arguments must be at most depth 3 and 1 KiB each")


ext = yaml.safe_load((root / "lid-extension.yaml").read_text())
check(ext, load_schema("extension.json"), "lid-extension.yaml")
integration_schema = load_schema("integration.json")
for rel in ext.get("integrations", []):
    doc = yaml.safe_load((root / rel).read_text())
    check_extra(doc, rel)
    check(doc, integration_schema, rel)
    for kind in ("files", "scripts"):
        for prim in doc.get(kind, []):
            src = prim.get("source")
            if src is None:
                continue
            p = (root / src).resolve()
            if ".." in pathlib.PurePosixPath(src).parts or root not in p.parents:
                errors.append(f"{rel}: source {src} leaves the repo")
            elif not p.is_file():
                errors.append(f"{rel}: source {src} does not exist")

# The setup guide (epic heylid/lid-system-docs#139, contract section 4): a Markdown file in this
# repository, at most 16 KiB, no templates.
SETUP_MAX = 16 * 1024
setup = ext.get("setup")
if setup is None:
    errors.append("lid-extension.yaml: setup is missing")
else:
    sp = (root / setup).resolve()
    if pathlib.PurePosixPath(setup).is_absolute() or ".." in pathlib.PurePosixPath(setup).parts or root not in sp.parents:
        errors.append(f"lid-extension.yaml: setup {setup} leaves the repo")
    elif not sp.is_file():
        errors.append(f"lid-extension.yaml: setup {setup} does not exist")
    else:
        raw = sp.read_bytes()
        if len(raw) > SETUP_MAX:
            errors.append(f"{setup}: {len(raw)} bytes, more than {SETUP_MAX}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{setup}: not UTF-8")
            text = ""
        if "{{" in text or "{%" in text:
            errors.append(f"{setup}: contains a template")
        if not re.search(r"^## Failures$", text, re.M):
            errors.append(f"{setup}: no '## Failures' section")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("manifests valid")
