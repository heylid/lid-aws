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
integrations_by_name = {}
for rel in ext.get("integrations", []):
    doc = yaml.safe_load((root / rel).read_text())
    if isinstance(doc, dict) and doc.get("name"):
        integrations_by_name[doc["name"]] = doc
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

# Hooks files (epic heylid/lid-system-docs#230, IN1/IN6/IN7/IN9): each declares one
# integration in this extension, its signature scheme, and (for component registration) a
# component — built-in {name, path} or custom {name, build, output} — bound to one of that
# integration's credential slots, with targets from a component_list instance parameter,
# a singleton, or a named parameter. lid-profiles validates authoritatively on ingest;
# this keeps the vendored copy honest in CI before that.
for rel in ext.get("hooks", []):
    hp = (root / rel).resolve()
    if pathlib.PurePosixPath(rel).is_absolute() or ".." in pathlib.PurePosixPath(rel).parts or root not in hp.parents:
        errors.append(f"{rel}: hooks file leaves the repo")
        continue
    if not hp.is_file():
        errors.append(f"{rel}: hooks file does not exist")
        continue
    doc = yaml.safe_load(hp.read_text())
    if not isinstance(doc, dict):
        errors.append(f"{rel}: hooks file is not a mapping")
        continue
    integ_name = doc.get("integration")
    integ = integrations_by_name.get(integ_name)
    if integ is None:
        errors.append(f"{rel}: integration {integ_name!r} is not an integration in this extension")
        continue
    sig = doc.get("signature") or {}
    scheme = sig.get("scheme")
    if scheme not in ("header-secret", "hmac-sha256"):
        errors.append(f"{rel}: signature.scheme must be header-secret or hmac-sha256")
    if scheme == "header-secret" and not sig.get("header"):
        errors.append(f"{rel}: signature.header is required for header-secret")
    if not sig.get("secret_source"):
        errors.append(f"{rel}: signature.secret_source is required")
    reg = doc.get("registration") or {}
    mode = reg.get("mode", "manual")
    if mode not in ("manual", "component"):
        errors.append(f"{rel}: registration.mode must be manual or component")
    comp = doc.get("component")
    if mode == "component":
        if not isinstance(comp, dict) or not comp.get("name"):
            errors.append(f"{rel}: component {{name, path}} (or built) is required for component registration")
        elif comp.get("path"):
            cp = (root / comp["path"]).resolve()
            if ".." in pathlib.PurePosixPath(comp["path"]).parts or root not in cp.parents:
                errors.append(f"{rel}: component.path {comp['path']} leaves the repo")
            elif not (cp / "Cargo.toml").is_file():
                errors.append(f"{rel}: component.path {comp['path']} does not exist (no Cargo.toml there)")
        elif not (comp.get("build") and comp.get("output")):
            errors.append(f"{rel}: component needs a built-in path or a custom build and output")
        slots = {c.get("name") for c in integ.get("credentials", [])}
        if reg.get("credential_slot") not in slots:
            errors.append(f"{rel}: registration.credential_slot {reg.get('credential_slot')!r} is not a slot of integration {integ_name}")
    targets = reg.get("targets") or {}
    if isinstance(targets, dict) and targets.get("kind") == "component_list":
        if mode != "component":
            errors.append(f"{rel}: component_list targets need component registration (list_targets)")
        params = {p.get("name") for p in integ.get("parameters", [])}
        if targets.get("parameter") not in params:
            errors.append(f"{rel}: targets.parameter {targets.get('parameter')!r} is not a parameter of integration {integ_name}")
    if doc.get("guide"):
        gp = (root / doc["guide"]).resolve()
        if ".." in pathlib.PurePosixPath(doc["guide"]).parts or root not in gp.parents or not gp.is_file():
            errors.append(f"{rel}: guide {doc['guide']} does not exist")
    types = doc.get("types") or []
    if not types:
        errors.append(f"{rel}: at least one hook type is required")
    seen = set()
    for t in types:
        if not isinstance(t, dict):
            errors.append(f"{rel}: each type must be a mapping")
            continue
        tname = t.get("name", "")
        if not str(tname).startswith(f"{integ_name}."):
            errors.append(f"{rel}: type {tname!r} must be prefixed with {integ_name}.")
        if tname in seen:
            errors.append(f"{rel}: duplicate type {tname!r}")
        seen.add(tname)
        if not t.get("schema"):
            errors.append(f"{rel}: type {tname!r} has no schema")
        delivery = t.get("delivery") or {}
        if delivery.get("mode") not in ("direct", "wasm"):
            errors.append(f"{rel}: type {tname!r} delivery.mode must be direct or wasm")
        if delivery.get("mode") == "direct" and not (delivery.get("match") or {}).get("value"):
            errors.append(f"{rel}: type {tname!r} direct delivery needs a match value")
        _match = delivery.get("match")
        if delivery.get("mode") == "direct" and isinstance(_match, dict):
            # Canonical match keys only (lid-hooks normalized_match + profiles
            # schema): {field, value} or {header, value}. A stray spelling
            # such as payload_field matches nothing downstream.
            if not set(_match) <= {"field", "header", "value"} or ("field" in _match) == ("header" in _match):
                errors.append(
                    f"{rel}: type {tname!r} direct delivery match must use canonical field/header + value"
                )
        # Dedup (IN5): a direct type needs a declared delivery-id source, or
        # lid-hooks cannot recognise provider retries (e.g. EventBridge's
        # at-least-once redelivery) — for aws.cloudwatch_alarm that is the
        # envelope `id` via delivery_id_field.
        if delivery.get("mode") == "direct" and not (
            delivery.get("delivery_id_header") or delivery.get("delivery_id_field")
        ):
            errors.append(
                f"{rel}: type {tname!r} direct delivery needs a delivery_id_header or delivery_id_field (dedup)"
            )
        for _did_key in ("delivery_id_header", "delivery_id_field"):
            _did = delivery.get(_did_key)
            if _did is not None and (not isinstance(_did, str) or not _did.strip()):
                errors.append(f"{rel}: type {tname!r} delivery.{_did_key} must be a non-empty string")
        _did_field = delivery.get("delivery_id_field")
        if isinstance(_did_field, str) and _did_field.strip():
            # Walk every dotted segment through the declared schema properties
            # (e.g. detail.alarmName descends into detail's properties): a
            # segment that is not declared at that level — including a schema
            # with no properties there — means the declared path reads nothing
            # at runtime and dedup would silently no-op.
            _cur = t.get("schema") or {}
            _bad = None
            for _seg in _did_field.split("."):
                _props = _cur.get("properties") if isinstance(_cur, dict) else None
                if not isinstance(_props, dict) or _seg not in _props:
                    _bad = _seg
                    break
                _cur = _props[_seg] or {}
            if _bad is not None:
                errors.append(
                    f"{rel}: type {tname!r} delivery_id_field {_did_field!r} is not a declared schema property path"
                )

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
