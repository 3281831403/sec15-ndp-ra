"""Public smoke tests for the NDP router-advertisement exercise."""

from __future__ import annotations

import pytest

from ndpra import (
    PREFERENCES,
    STAGES,
    address_source,
    default_router,
    parse_ra,
    profile,
    run_ra,
    select_router,
)

P64 = "20010db800ab0000"
P48 = "20010db800ab"


def router(name="r1", address="10.0.0.1", preference="high", lifetime=1800):
    return {"router": name, "address": address, "preference": preference, "lifetime": lifetime}


def prefix(text=P64, length=64, onlink=True, autonomous=True, preferred=3600, valid=7200):
    return {
        "prefix": text,
        "length": length,
        "onlink": onlink,
        "autonomous": autonomous,
        "preferred": preferred,
        "valid": valid,
    }


def ra(routers=None, prefixes=None, flags=None, mtu=1500, domain="ndp.lab.example"):
    return {
        "domain": domain,
        "interface": {"name": "eth0", "mtu": mtu},
        "routers": list([
            router(),
            router("r2", "10.0.0.2", "medium", 900),
            router("r3", "10.0.0.3", "low", 0),
        ] if routers is None else routers),
        "prefixes": list([
            prefix(),
            prefix(P48, 48, autonomous=False),
        ] if prefixes is None else prefixes),
        "flags": dict({"managed": False, "other": False} if flags is None else flags),
    }


def request(router="r1", index=0):
    return {"router": router, "prefix": index}


def test_document_bounds_and_prefix_shape():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["preferences"] == list(PREFERENCES)
    assert prof["min_mtu"] == 1280 and prof["max_lifetime"] == 9000
    state = parse_ra(ra())
    assert state["interface"] == {"name": "eth0", "mtu": 1500}
    assert [item["text"] for item in state["prefixes"]] == [P64 + "/64", P48 + "/48"]
    assert parse_ra(ra(mtu=1280))["interface"]["mtu"] == 1280
    for bad in (
        ra(mtu=1279),
        ra(mtu=9001),
        ra(routers=[router(lifetime=9001)]),
        ra(prefixes=[prefix(length=60)]),
        ra(prefixes=[prefix(P64.upper())]),
        ra(prefixes=[prefix(valid=3600)]),
        ra(prefixes=[prefix(), prefix()]),
        ra(flags={"managed": False}),
        dict(ra(), extra=1),
        ra(domain="NDP.lab.example"),
    ):
        with pytest.raises(ValueError):
            parse_ra(bad)


def test_default_router_uses_preference_and_lifetime():
    state = parse_ra(ra())
    assert default_router(state)["router"] == "r1"
    assert default_router(state)["preference"] == "high"
    medium = parse_ra(ra(routers=[router("r2", "10.0.0.2", "medium", 900),
                                 router("r3", "10.0.0.3", "low", 1800)]))
    assert default_router(medium)["router"] == "r2"
    dead = parse_ra(ra(routers=[router("r3", "10.0.0.3", "low", 0)]))
    assert default_router(dead) == {"router": "", "address": "", "preference": "", "lifetime": 0}
    assert select_router(state, "r2")["lifetime"] == 900
    with pytest.raises(ValueError):
        select_router(state, "r9")


def test_prefix_flags_drive_the_address_source():
    state = parse_ra(ra())
    assert address_source(state, state["prefixes"][0]) == "slaac"
    assert address_source(state, state["prefixes"][1]) == "dhcpv6"
    short = ra(prefixes=[prefix(P48, 48, autonomous=True)])
    failed = run_ra(short, request())
    assert failed["state"] == "rejected" and failed["reason"] == "autonomous_length"
    assert failed["stage"] == "prefix" and failed["stages"] == list(STAGES[:3])
    offlink = ra(prefixes=[prefix(onlink=False, autonomous=True)])
    assert run_ra(offlink, request())["reason"] == "autonomous_onlink"
    assert run_ra(ra(prefixes=[prefix(onlink=False, autonomous=False)]), request(router="r1", index=0))[
        "state"
    ] == "installed"


def test_managed_flag_conflicts_with_autonomous_prefix():
    state = parse_ra(ra())
    managed = ra(flags={"managed": True, "other": False})
    conflict = run_ra(managed, request())
    assert conflict["state"] == "rejected" and conflict["stage"] == "flag"
    assert conflict["reason"] == "managed_conflict" and conflict["stages"] == list(STAGES[:4])
    assert conflict["prefix"] == "" and conflict["source"] == "" and conflict["policy"] == ""
    other = ra(flags={"managed": False, "other": True},
               prefixes=[prefix(P48, 48, autonomous=False)])
    assert run_ra(other, request())["reason"] == "other_without_slaac"
    ok = run_ra(ra(flags={"managed": False, "other": True}), request())
    assert ok["state"] == "installed" and ok["source"] == "slaac"
    with pytest.raises(ValueError):
        run_ra(ra(), dict(request(), prefix=9))


def test_emit_reports_router_and_enforces_policy():
    out = run_ra(ra(), request())
    assert out["state"] == "installed" and out["stages"] == list(STAGES)
    assert out["stage"] == "emit" and out["router"] == "r1" and out["address"] == "10.0.0.1"
    assert out["preference"] == "high" and out["mtu"] == 1500
    assert out["prefix"] == P64 + "/64" and out["autonomous"] is True
    assert out["source"] == "slaac" and out["policy"] == "strict" and out["reason"] == ""
    low = run_ra(ra(), request(router="r3"))
    assert low["state"] == "rejected" and low["stage"] == "router"
    assert low["reason"] == "no_default"
    strict_low = run_ra(ra(routers=[router("r3", "10.0.0.3", "low", 1800)]), request(router="r3"))
    assert strict_low["state"] == "rejected" and strict_low["stage"] == "emit"
    assert strict_low["reason"] == "low_preference"
    loose = run_ra(ra(routers=[router("r3", "10.0.0.3", "low", 1800)]), request(router="r3"),
                   policy="loose")
    assert loose["state"] == "installed" and loose["reason"] == "low_preference"
    with pytest.raises(ValueError):
        run_ra(ra(), request(), policy="open")