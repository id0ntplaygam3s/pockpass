#!/usr/bin/env python3
"""Compose/docs consistency for the relay's trusted-proxy setting (spec 5.1.1, 5.6; D37, D41).

The relay decides a forwarded header is evidence by the peer ADDRESS (relay/config.go,
relay/server.go). docker-compose.yml therefore ships a TRUSTED_PROXIES row, and PROTOCOL.md,
README.md and .env.example all describe it. Four files that describe one setting drift: the
classic failure is the compose network subnet changing (or a project renaming it) while the
documented value, or the name the relay is told to trust, stays behind. That drift fails closed -
every request 403 tls_required - so it looks like a broken client rather than a broken file.

What this check asserts, measured from the files rather than from a description of them:

  1. docker-compose.yml's relay sets TRUSTED_PROXIES from a variable with a default, and that
     default parses by the same rules relay/config.go applies: every entry an IP address or a
     CIDR prefix, a bare address meaning one address, prefixes stored masked, and a prefix that
     covers every address (0.0.0.0/0, ::/0) refused outright.
  2. that default equals the subnet networks.tailnet declares, because the peer the relay must
     believe is the sidecar container living on that network.
  3. the same value appears in docs/PROTOCOL.md, README.md and .env.example: the shipped posture
     is documented, not just configured.
  4. PROTOCOL.md 5.1.1 and README.md's configuration reference both name TRUSTED_PROXIES.

Exit codes: 0 consistent, 1 inconsistent, 2 an input file is unreadable.

Controls: the checker plants three defects in its own copies of these files and requires each to
be caught, because a consistency check that cannot fail is not a check (docs/DECISIONS.md D39).
"""
import ipaddress
import re
import sys

ROOT = "."
COMPOSE = ROOT + "/docker-compose.yml"
PROTOCOL = ROOT + "/docs/PROTOCOL.md"
README = ROOT + "/README.md"
ENVFILE = ROOT + "/.env.example"

VAR_RE = re.compile(r"^\$\{([A-Z0-9_]+):-([^}]*)\}$")


def parse_entries(value):
    """Parse one TRUSTED_PROXIES value the way relay/config.go does. Returns (prefixes, problems)."""
    prefixes, problems = [], []
    for entry in value.split(","):
        entry = entry.strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                problems.append("TRUSTED_PROXIES entry %r is not a CIDR prefix" % entry)
                continue
            if net.prefixlen == 0:
                problems.append("TRUSTED_PROXIES entry %r would trust every address" % entry)
                continue
            prefixes.append(str(net))
            continue
        try:
            ip = ipaddress.ip_address(entry)
        except ValueError:
            problems.append("TRUSTED_PROXIES entry %r is not an IP address or CIDR prefix" % entry)
            continue
        bits = 128 if ip.version == 6 else 32
        prefixes.append("%s/%d" % (ip, bits))
    return prefixes, problems


def read(path):
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as exc:
        fail(2, "cannot read %s: %s" % (path, exc))
    if not text.strip():
        fail(2, "%s is empty" % path)
    return text


def fail(code, msg):
    print(msg)
    print("COMPOSE_PROXY_CHECK_STATUS=%d" % code)
    sys.exit(code)


def compose_default(compose_text):
    """Return (variable_name, default_value, declared_subnet, problems) from the compose text.

    Problems are returned, not exited: assess() is also run against deliberately defective copies
    of these files, and a defect that ends the process would look like a caught defect.
    """
    try:
        import yaml
    except ImportError as exc:
        # Exit 2 rather than skipping the gate: a consistency check that silently does nothing when a
        # dependency is missing is the failure class D41 exists to catch.
        return "", "", [], ["COMPOSE_PROXY_NO_YAML PyYAML is not importable (%s): this gate reads "
                            "docker-compose.yml as YAML and refuses to guess instead" % exc]
    try:
        doc = yaml.safe_load(compose_text)
    except Exception as exc:
        return "", "", "", ["COMPOSE_YAML_UNPARSEABLE %s" % exc]
    problems = []
    env = doc.get("services", {}).get("relay", {}).get("environment", {}) or {}
    if "TRUSTED_PROXIES" not in env:
        problems.append("COMPOSE_PROXY_MISSING docker-compose.yml relay sets no TRUSTED_PROXIES "
                        "(spec 5.1.1: REQUIRE_TLS_HEADER=true with nothing named refuses the sidecar too)")
        return "", "", "", problems
    raw = str(env["TRUSTED_PROXIES"])
    m = VAR_RE.match(raw)
    if not m:
        problems.append("COMPOSE_PROXY_NOT_OVERRIDABLE TRUSTED_PROXIES is %r; the file should read "
                        "${NAME:-default} so an operator can rename the proxy without editing the file" % raw)
        return "", "", raw, problems
    var, default = m.group(1), m.group(2)
    nets = (doc.get("networks", {}).get("tailnet", {}) or {}).get("ipam", {}).get("config", []) or []
    if not nets or "subnet" not in nets[0]:
        problems.append("COMPOSE_SUBNET_IMPLICIT networks.tailnet declares no ipam subnet, so the sidecar's "
                        "address is auto-assigned and the named prefix cannot be checked against it")
        return var, default, "", problems
    return var, default, nets[0]["subnet"], problems


def assess(compose_text, protocol_text, readme_text, env_text):
    """Every assertion in one place, so the planted-defect controls use the same code."""
    problems = []
    var, default, subnet, cp = compose_default(compose_text)
    problems += cp
    prefixes, bad = parse_entries(default)
    problems += ["COMPOSE_PROXY_INVALID %s" % p for p in bad]
    if not prefixes:
        problems.append("COMPOSE_PROXY_EMPTY TRUSTED_PROXIES default %r names no address" % default)
    if default != subnet:
        problems.append("COMPOSE_PROXY_SUBNET_MISMATCH TRUSTED_PROXIES default %r does not equal the "
                        "declared tailnet subnet %r: the relay would refuse the sidecar it ships"
                        % (default, subnet))
    for label, text in (("docs/PROTOCOL.md", protocol_text), ("README.md", readme_text),
                        (".env.example", env_text)):
        if subnet not in text and default not in text:
            problems.append("DOC_VALUE_MISSING %s does not mention %s" % (label, subnet))
    if "TRUSTED_PROXIES" not in protocol_text:
        problems.append("DOC_SETTING_MISSING docs/PROTOCOL.md never names TRUSTED_PROXIES")
    if "| `TRUSTED_PROXIES` |" not in readme_text:
        problems.append("DOC_SETTING_MISSING README.md configuration reference has no TRUSTED_PROXIES row")
    return var, default, subnet, problems


def controls():
    """Plant defects in copies of the real files; each one must be caught by assess()."""
    compose = read(COMPOSE)
    protocol, readme, env = read(PROTOCOL), read(README), read(ENVFILE)
    var, default, subnet, problems = assess(compose, protocol, readme, env)
    if problems:
        fail(1, "COMPOSE_PROXY_INCONSISTENT\n" + "\n".join("  " + p for p in problems))

    planted = [
        ("subnet changed under a stale TRUSTED_PROXIES default",
         compose.replace("subnet: %s" % subnet, "subnet: 10.44.0.0/24"),
         protocol, readme, env, "COMPOSE_PROXY_SUBNET_MISMATCH"),
        ("TRUSTED_PROXIES default widened to every address",
         compose.replace(":-%s}" % default, ":-0.0.0.0/0}"),
         protocol, readme, env, "would trust every address"),
        ("the setting deleted from the relay environment",
         re.sub(r"[ ]{6}TRUSTED_PROXIES: .*\n", "", compose),
         protocol, readme, env, "COMPOSE_PROXY_MISSING"),
    ]
    caught = 0
    for name, c2, p2, r2, e2, expect in planted:
        got = assess(c2, p2, r2, e2)[3]
        if any(expect in p for p in got):
            caught += 1
        else:
            print("CONTROL_NOT_CAUGHT  %s (expected %r, got %r)" % (name, expect, got))
    print("compose proxy controls: %d/%d" % (caught, len(planted)))
    if caught != len(planted):
        fail(1, "COMPOSE_PROXY_CONTROLS_FAILED a planted drift survived the check")

    print("compose TRUSTED_PROXIES: ${%s:-%s} -> %s"
          % (var, default, ", ".join(parse_entries(default)[0])))
    print("compose tailnet subnet: %s" % subnet)
    print("documented in: docs/PROTOCOL.md, README.md, .env.example")
    print("COMPOSE_PROXY_CHECK_OK the shipped TRUSTED_PROXIES names the network the sidecar lives on")
    print("COMPOSE_PROXY_CHECK_STATUS=0")


if __name__ == "__main__":
    controls()
