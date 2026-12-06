"""NDP router-advertisement processing and default-router election."""

from __future__ import annotations

ERROR = "invalid ndp ra request"
STAGES = ("document", "router", "prefix", "flag", "emit")
PREFERENCES = ("high", "medium", "low")
RANK = {"high": 2, "medium": 1, "low": 0}
FLAGS = ("managed", "other")
POLICIES = ("strict", "loose")
DEFAULT_POLICY = "strict"
MAX_ROUTERS = 8
MAX_PREFIXES = 8
MAX_NAME = 16
MAX_DOMAIN = 253
MAX_DOMAIN_LABELS = 4
MAX_LIFETIME = 9000
MAX_MTU = 9000
MIN_MTU = 1280
MAX_PREFERRED = 86400
MAX_VALID = 86400
LENGTHS = (48, 56, 64)
HEX = frozenset("0123456789abcdef")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, size):
    if not isinstance(value, str) or not value.isascii() or len(value) != size:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _name(value):
    text = _text(value, MAX_NAME)
    if text[0] == "-" or text[-1] == "-":
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def _domain(value):
    text = _text(value, MAX_DOMAIN)
    labels = text.split(".")
    if not 2 <= len(labels) <= MAX_DOMAIN_LABELS:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def _ipv4(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        if int(part) > 255:
            raise ValueError(ERROR)
    if not 1 <= int(parts[0]) <= 223:
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the vocabulary, the stage order and the advertisement budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "preferences": list(PREFERENCES),
        "flags": list(FLAGS),
        "lengths": list(LENGTHS),
        "min_mtu": MIN_MTU,
        "max_lifetime": MAX_LIFETIME,
    }


def parse_ra(document):
    """Validate one router-advertisement document and freeze its tables."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"domain", "interface", "routers", "prefixes", "flags"}:
        raise ValueError(ERROR)
    domain = _domain(document["domain"])
    interface = document["interface"]
    if not isinstance(interface, dict) or set(interface) != {"name", "mtu"}:
        raise ValueError(ERROR)
    name = _name(interface["name"])
    mtu = _count(interface["mtu"], MIN_MTU, MAX_MTU)
    routers = document["routers"]
    if not isinstance(routers, list) or not 1 <= len(routers) <= MAX_ROUTERS:
        raise ValueError(ERROR)
    frozen_routers = []
    names = set()
    addresses = set()
    for entry in routers:
        if not isinstance(entry, dict) or set(entry) != {
            "router",
            "address",
            "preference",
            "lifetime",
        }:
            raise ValueError(ERROR)
        router = _name(entry["router"])
        address = _ipv4(entry["address"])
        if entry["preference"] not in PREFERENCES:
            raise ValueError(ERROR)
        if router in names or address in addresses:
            raise ValueError(ERROR)
        names.add(router)
        addresses.add(address)
        frozen_routers.append(
            {
                "router": router,
                "address": address,
                "preference": entry["preference"],
                "lifetime": _count(entry["lifetime"], 0, MAX_LIFETIME),
            }
        )
    prefixes = document["prefixes"]
    if not isinstance(prefixes, list) or not 1 <= len(prefixes) <= MAX_PREFIXES:
        raise ValueError(ERROR)
    frozen_prefixes = []
    texts = set()
    for entry in prefixes:
        if not isinstance(entry, dict) or set(entry) != {
            "prefix",
            "length",
            "onlink",
            "autonomous",
            "preferred",
            "valid",
        }:
            raise ValueError(ERROR)
        length = entry["length"]
        if length not in LENGTHS:
            raise ValueError(ERROR)
        prefix = _hex(entry["prefix"], length // 4)
        for key in ("onlink", "autonomous"):
            if not isinstance(entry[key], bool):
                raise ValueError(ERROR)
        preferred = _count(entry["preferred"], 0, MAX_PREFERRED)
        valid = _count(entry["valid"], 0, MAX_VALID)
        if valid <= preferred:
            raise ValueError(ERROR)
        text = prefix + "/" + str(length)
        if text in texts:
            raise ValueError(ERROR)
        texts.add(text)
        frozen_prefixes.append(
            {
                "prefix": prefix,
                "length": length,
                "text": text,
                "onlink": entry["onlink"],
                "autonomous": entry["autonomous"],
                "preferred": preferred,
                "valid": valid,
            }
        )
    flags = document["flags"]
    if not isinstance(flags, dict) or set(flags) != set(FLAGS):
        raise ValueError(ERROR)
    for key in FLAGS:
        if not isinstance(flags[key], bool):
            raise ValueError(ERROR)
    return {
        "domain": domain,
        "interface": {"name": name, "mtu": mtu},
        "routers": frozen_routers,
        "prefixes": frozen_prefixes,
        "flags": {key: flags[key] for key in FLAGS},
    }


def default_router(state):
    """Elect the default router among the advert routers that are still alive."""
    alive = [item for item in state["routers"] if item["lifetime"] > 0]
    if not alive:
        return {"router": "", "address": "", "preference": "", "lifetime": 0}
    chosen = max(alive, key=lambda item: (RANK[item["preference"]], item["lifetime"]))
    return dict(chosen)


def select_router(state, name):
    """Return one advertised router by name."""
    for item in state["routers"]:
        if item["router"] == name:
            return dict(item)
    raise ValueError(ERROR)


def address_source(state, prefix):
    """Report where the address of one prefix comes from."""
    if prefix["autonomous"] and not state["flags"]["managed"]:
        return "slaac"
    return "dhcpv6"


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "router": "",
        "address": "",
        "preference": "",
        "mtu": 0,
        "prefix": "",
        "autonomous": False,
        "source": "",
        "policy": "",
    }


def run_ra(document, request, policy=DEFAULT_POLICY):
    """Walk document, router, prefix, flag and emit for one advertisement."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_ra(document)
    except (ValueError, TypeError):
        return _reject("document", "ra_document")
    if not isinstance(request, dict):
        raise ValueError(ERROR)
    if set(request) != {"router", "prefix"}:
        raise ValueError(ERROR)
    chosen = select_router(state, _name(request["router"]))
    if chosen["lifetime"] == 0:
        return _reject("router", "no_default")
    index = request["prefix"]
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < len(state["prefixes"]):
        raise ValueError(ERROR)
    prefix = state["prefixes"][index]
    if prefix["autonomous"] and prefix["length"] != 64:
        return _reject("prefix", "autonomous_length")
    if prefix["autonomous"] and not prefix["onlink"]:
        return _reject("prefix", "autonomous_onlink")
    if state["flags"]["managed"] and prefix["autonomous"]:
        return _reject("flag", "managed_conflict")
    if state["flags"]["other"] and not any(item["autonomous"] for item in state["prefixes"]):
        return _reject("flag", "other_without_slaac")
    if policy == "strict" and chosen["preference"] == "low":
        return _reject("emit", "low_preference")
    return {
        "state": "installed",
        "stage": "emit",
        "reason": "low_preference" if chosen["preference"] == "low" else "",
        "stages": list(STAGES),
        "router": chosen["router"],
        "address": chosen["address"],
        "preference": chosen["preference"],
        "mtu": state["interface"]["mtu"],
        "prefix": prefix["text"],
        "autonomous": prefix["autonomous"],
        "source": address_source(state, prefix),
        "policy": policy,
    }