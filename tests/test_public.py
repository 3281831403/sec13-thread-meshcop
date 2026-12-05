"""Public checks for the Thread MeshCoP admission walk."""

from __future__ import annotations

import hashlib

import pytest

from meshcop import (
    STAGES,
    admit_joiner,
    build_network,
    check_joiner,
    check_steering,
    parse_petition,
    profile,
    steering_bit,
)

STEERING = "a5ff"
MASTER = "aa" * 16
NAME = "open"


def steer(steering, eui64):
    raw = bytes.fromhex(steering)
    return hashlib.sha256(raw + bytes.fromhex(eui64)).digest()[0] % (len(raw) * 8)


def find(steering, wanted):
    raw = bytes.fromhex(steering)
    for index in range(512):
        dev = "%016x" % (0x0013A20040000000 + index)
        bit = steer(steering, dev)
        if bool(raw[bit // 8] & (1 << (bit % 8))) is wanted:
            return dev
    raise AssertionError("no candidate")


ON = find(STEERING, True)
OFF = find(STEERING, False)


def document(joiner=ON, steering=STEERING, session=7, lifetime=300, caps=5,
             discerner="aabb", name=NAME, channel=15, pan=4660, master=MASTER):
    return {
        "commissioner": {"session": session, "steering": steering, "lifetime": lifetime},
        "joiner": {"eui64": joiner, "discerner": discerner, "caps": caps},
        "network": {"name": name, "channel": channel, "pan": pan, "master": master},
    }


def joined(**options):
    return check_joiner(parse_petition(document(**options)))


def steered(**options):
    return check_steering(joined(**options))


def test_petition_fields_and_limits():
    front = profile()
    assert front["max_steering"] == 16 and front["channels"] == [11, 26]
    assert front["max_lifetime"] == 600 and front["stages"] == list(STAGES)

    state = parse_petition(document())
    assert state["state"] == "petitioned" and state["stages"] == ["petition"]
    assert state["session"] == 7 and state["steering"] == STEERING
    assert state["lifetime"] == 300

    for bad in (
        document(session=0),
        document(steering="00"),
        document(steering="a" * 33),
        document(steering="a5ff0"),
        document(lifetime=601),
        document(lifetime=-1),
    ):
        with pytest.raises(ValueError):
            parse_petition(bad)
    extra = document()
    extra["commissioner"]["note"] = "x"
    with pytest.raises(ValueError):
        parse_petition(extra)
    missing = document()
    del missing["network"]
    with pytest.raises(ValueError):
        parse_petition(missing)


def test_joiner_block():
    state = joined()
    assert state["state"] == "joined" and state["stages"] == list(STAGES[:2])
    assert state["eui64"] == ON and state["caps"] == 5 and state["discerner"] == "aabb"

    for bad in (
        document(joiner="0013a2004000000"),
        document(joiner="0013a2004000000g"),
        document(joiner="0013A20040000000"),
        document(caps=8),
        document(caps=-1),
        document(discerner="aab"),
        document(discerner="a" * 33),
    ):
        with pytest.raises(ValueError):
            check_joiner(parse_petition(bad))
    with pytest.raises(ValueError):
        check_joiner({"state": "other"})


def test_steering_bit_and_test():
    assert steering_bit(STEERING, ON) == steer(STEERING, ON)
    assert steering_bit(STEERING, OFF) == steer(STEERING, OFF)
    assert 0 <= steering_bit("a5ff", ON) < 16
    assert steering_bit("a5ffa5ff", ON) < 32

    accepted = steered()
    assert accepted["state"] == "steered" and accepted["stages"] == list(STAGES[:3])
    assert accepted["bit"] == steer(STEERING, ON)

    with pytest.raises(ValueError):
        check_steering(joined(joiner=OFF))
    with pytest.raises(ValueError):
        steering_bit(STEERING, "0013")
    with pytest.raises(ValueError):
        check_steering({"state": "other"})


def test_network_block_and_key():
    state = build_network(steered())
    assert state["state"] == "networked" and state["stages"] == list(STAGES[:4])
    assert state["channel"] == 15 and state["pan"] == 4660 and state["name"] == NAME
    seed = bytes.fromhex(MASTER) + NAME.encode("ascii") + (15).to_bytes(2, "big")
    assert state["network_key"] == hashlib.sha256(seed).hexdigest()[:32]

    wider = build_network(steered(channel=16))
    assert wider["network_key"] != state["network_key"]
    renamed = build_network(steered(name="closed"))
    assert renamed["network_key"] != state["network_key"]

    for bad in (
        document(channel=10),
        document(channel=27),
        document(pan=0),
        document(pan=0xFFFF),
        document(name=""),
        document(name="Open"),
        document(name="o" * 17),
        document(master="aa"),
        document(master="AA" * 16),
    ):
        with pytest.raises(ValueError):
            build_network(check_steering(check_joiner(parse_petition(bad))))
    with pytest.raises(ValueError):
        build_network({"state": "other"})


def test_admission_report_and_refusals():
    report = admit_joiner(document())
    assert report["state"] == "admitted" and report["stages"] == list(STAGES)
    assert report["bit"] == steer(STEERING, ON) and report["eui64"] == ON
    assert report["channel"] == 15 and report["pan"] == 4660
    seed = bytes.fromhex(MASTER) + NAME.encode("ascii") + (15).to_bytes(2, "big")
    assert report["network_key"] == hashlib.sha256(seed).hexdigest()[:32]
    assert admit_joiner(document()) == report

    for bad, stage, stages in (
        (document(steering="00"), "petition", []),
        (document(caps=9), "joiner", list(STAGES[:1])),
        (document(joiner=OFF), "steering", list(STAGES[:2])),
        (document(channel=27), "network", list(STAGES[:3])),
    ):
        refused = admit_joiner(bad)
        assert refused["state"] == "rejected" and refused["stage"] == stage
        assert refused["stages"] == stages
        assert refused["bit"] == -1 and refused["network_key"] == ""
        assert refused["channel"] == 0 and refused["pan"] == 0