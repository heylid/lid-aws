#!/usr/bin/env python3
"""Validate lid-extension.yaml and the integrations it lists against the JSON Schemas in schemas/.

Also checks that every `source:` file exists and stays inside the repo.
"""
import json
import pathlib
import sys

import jsonschema
import yaml

root = pathlib.Path(__file__).resolve().parent.parent
errors = []


def load_schema(name):
    return json.loads((root / "schemas" / name).read_text())


def check(doc, schema, label):
    for e in jsonschema.Draft202012Validator(schema).iter_errors(doc):
        where = "/".join(str(p) for p in e.absolute_path) or "(root)"
        errors.append(f"{label}: {where}: {e.message}")


ext = yaml.safe_load((root / "lid-extension.yaml").read_text())
check(ext, load_schema("extension.json"), "lid-extension.yaml")
integration_schema = load_schema("integration.json")
for rel in ext.get("integrations", []):
    doc = yaml.safe_load((root / rel).read_text())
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

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("manifests valid")
