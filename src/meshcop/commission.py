"""Thread MeshCoP: petition, joiner block, steering mask, network key.

A petition names a commissioner session, a steering blob of two to sixteen hex
characters that may not be all zero, and a lifetime of zero to six hundred
seconds.  The joiner block carries a sixty four bit address of sixteen lower
case hex characters, a discerner of two to thirty two hex characters and a
capability byte whose bits run from zero to two.  The steering blob is a bloom
filter: the bit of a joiner is the first digest byte of the steering blob
followed by the joiner address, taken modulo the bit count of the blob, and the
joiner is admitted only when that very bit is set.  The network block names the
network, picks a channel from eleven to twenty six and a personal area network
identifier from one to six thousand five hundred fifty four, and the network key
is the digest of the master key, the name and the big endian channel, cut to
thirty two characters.  The walk is petition, joiner, steering, network and
report, and a refusal hands back no bit, no key and no network identity.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid meshcop petition"
STAGES = ("petition", "joiner", "steering", "network", "report")
MAX_STEERING = 16
MIN_STEERING = 2
MAX_LIFETIME = 600
MIN_DISCERNER = 2
MAX_DISCERNER = 32
MAX_CAPS = 7
MIN_CHANNEL = 11
MAX_CHANNEL = 26
MAX_PAN = 0xFFFE
NAME_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
HEX_CHARS = "0123456789abcdef"


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high):
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the steering size, the ranges and the stage list."""
    return {
        "max_steering": MAX_STEERING,
        "max_lifetime": MAX_LIFETIME,
        "max_caps": MAX_CAPS,
        "channels": [MIN_CHANNEL, MAX_CHANNEL],
        "max_pan": MAX_PAN,
        "stages": list(STAGES),
    }


def parse_petition(document):
    """Check the commissioner session, the steering blob and the lifetime."""
    if not isinstance(document, dict) or set(document) != {"commissioner", "joiner", "network"}:
        raise ValueError(ERROR)
    commissioner = document["commissioner"]
    if not isinstance(commissioner, dict) or set(commissioner) != {"session", "steering", "lifetime"}:
        raise ValueError(ERROR)
    session = _int(commissioner["session"], 1, 0xFFFF)
    steering = _hex(commissioner["steering"], 2 * MIN_STEERING, 2 * MAX_STEERING)
    if not any(int(steering[index:index + 2], 16) for index in range(0, len(steering), 2)):
        raise ValueError(ERROR)
    lifetime = _int(commissioner["lifetime"], 0, MAX_LIFETIME)
    return {
        "state": "petitioned",
        "stage": "petition",
        "stages": list(STAGES[:1]),
        "session": session,
        "steering": steering,
        "lifetime": lifetime,
        "joiner": document["joiner"],
        "network": document["network"],
    }


def check_joiner(state):
    """Check the joiner address, the discerner and the capability byte."""
    if not isinstance(state, dict) or state.get("state") != "petitioned":
        raise ValueError(ERROR)
    joiner = state["joiner"]
    if not isinstance(joiner, dict) or set(joiner) != {"eui64", "discerner", "caps"}:
        raise ValueError(ERROR)
    eui64 = _hex(joiner["eui64"], 16, 16)
    discerner = _hex(joiner["discerner"], 2 * MIN_DISCERNER, 2 * MAX_DISCERNER)
    caps = _int(joiner["caps"], 0, MAX_CAPS)
    out = dict(state)
    out.update(state="joined", stage="joiner", stages=list(STAGES[:2]), eui64=eui64,
               discerner=discerner, caps=caps)
    return out


def steering_bit(steering, eui64):
    """Find the bloom filter bit of one joiner."""
    blob = _hex(steering, 2 * MIN_STEERING, 2 * MAX_STEERING)
    eui64 = _hex(eui64, 16, 16)
    seed = hashlib.sha256(bytes.fromhex(blob) + bytes.fromhex(eui64)).digest()
    return seed[0] % (len(bytes.fromhex(blob)) * 8)


def check_steering(state):
    """Admit the joiner only when its own bit is set."""
    if not isinstance(state, dict) or state.get("state") != "joined":
        raise ValueError(ERROR)
    bit = steering_bit(state["steering"], state["eui64"])
    byte = bytes.fromhex(state["steering"])[bit // 8]
    mask = 1 << (bit % 8)
    if not byte & mask:
        raise ValueError(ERROR)
    out = dict(state)
    out.update(state="steered", stage="steering", stages=list(STAGES[:3]), bit=bit)
    return out


def build_network(state):
    """Check the network block and derive the network key."""
    if not isinstance(state, dict) or state.get("state") != "steered":
        raise ValueError(ERROR)
    network = state["network"]
    if not isinstance(network, dict) or set(network) != {"name", "channel", "pan", "master"}:
        raise ValueError(ERROR)
    name = network["name"]
    if not isinstance(name, str) or not 1 <= len(name) <= 16:
        raise ValueError(ERROR)
    if any(char not in NAME_CHARS for char in name):
        raise ValueError(ERROR)
    channel = _int(network["channel"], MIN_CHANNEL, MAX_CHANNEL)
    pan = _int(network["pan"], 1, MAX_PAN)
    master = _hex(network["master"], 32, 32)
    seed = bytes.fromhex(master) + name.encode("ascii") + channel.to_bytes(2, "big")
    key = hashlib.sha256(seed).hexdigest()[:32]
    out = dict(state)
    out.update(state="networked", stage="network", stages=list(STAGES[:4]), channel=channel,
               pan=pan, name=name, network_key=key)
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "bit": -1,
        "network_key": "",
        "channel": 0,
        "pan": 0,
    }


def admit_joiner(document):
    """Walk petition, joiner, steering, network and report."""
    try:
        petition = parse_petition(document)
    except ValueError:
        return _reject("petition", "malformed_petition")
    try:
        joined = check_joiner(petition)
    except ValueError:
        return _reject("joiner", "joiner_refused")
    try:
        steered = check_steering(joined)
    except ValueError:
        return _reject("steering", "steering_refused")
    try:
        networked = build_network(steered)
    except ValueError:
        return _reject("network", "network_refused")
    return {
        "state": "admitted",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "bit": networked["bit"],
        "eui64": networked["eui64"],
        "network_key": networked["network_key"],
        "channel": networked["channel"],
        "pan": networked["pan"],
    }