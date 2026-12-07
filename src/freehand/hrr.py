"""Holographic Reduced Representations (HRR) with phase encoding.

HRR is a vector symbolic architecture: it folds compositional structure into
fixed-width distributed vectors. This module uses *phase vectors* — each concept
is a vector of angles in [0, 2pi) — with three algebraic operations:

  bind   circular convolution (phase addition)    associates two concepts
  unbind circular correlation (phase subtraction)  retrieves a bound value
  bundle superposition (phase addition, mod 2pi)   merges several concepts

Phase encoding is numerically stable, sidesteps the magnitude collapse of
complex-number HRRs, and maps cleanly onto cosine similarity.

Atoms come from SHA-256 counter blocks, so a word maps to the same vector across
processes, machines and Python versions. Serialisation matches the on-disk layout
of the hermes holographic memory store (the b"HRR1" magic followed by little-endian
float32 phases), so a vector written by that store reads back here and vice versa.
Float32 is lossless relative to the uint16 phase quantisation the atoms come from.

The implementation is pure standard library: no numpy, no third-party import. It
stays Python 3.9-compatible so it can run unchanged inside a task container.

References:
  Plate (1995)  Holographic Reduced Representations
  Gayler (2004) Vector Symbolic Architectures answer Jackendoff's challenges
"""
from __future__ import annotations

import hashlib
import logging
import math
import struct
from typing import List, Sequence, Tuple

logger = logging.getLogger(__name__)

Vector = List[float]

TWO_PI = 2.0 * math.pi

# A SHA-256 digest is 32 bytes = 16 uint16 values.
_VALUES_PER_BLOCK = 16
_UINT16_SCALE = TWO_PI / 65536.0

# On-disk serialisation header of the hermes holographic store: a 4-byte magic
# ahead of the little-endian float32 phases.
_HRR_MAGIC = b"HRR1"

# Reserved atoms. encode_text falls back to the first for empty input; encode_fact
# tags its components with the role atoms so they can be told apart after bundling.
_EMPTY = "__hrr_empty__"
_ROLE_CONTENT = "__hrr_role_content__"
_ROLE_ENTITY = "__hrr_role_entity__"


def encode_atom(word: str, dim: int = 1024) -> Vector:
    """Deterministic phase vector for a word, via SHA-256 counter blocks.

    Hashing (not an RNG) keeps the vector identical everywhere. Each block is
    ``sha256(f"{word}:{i}")`` for i = 0, 1, ...; its 16 little-endian uint16s
    scale to phases in [0, 2pi). The first ``dim`` phases are returned.
    """
    if dim <= 0:
        raise ValueError(f"dim must be positive, got {dim}")

    phases: Vector = []
    blocks_needed = -(-dim // _VALUES_PER_BLOCK)  # ceil without float error
    for i in range(blocks_needed):
        digest = hashlib.sha256(f"{word}:{i}".encode()).digest()
        for value in struct.unpack("<16H", digest):
            phases.append(value * _UINT16_SCALE)
    del phases[dim:]
    return phases


def _check_pair(a: Sequence[float], b: Sequence[float]) -> None:
    if len(a) != len(b):
        raise ValueError(f"vector lengths differ: {len(a)} != {len(b)}")


def bind(a: Vector, b: Vector) -> Vector:
    """Circular convolution: element-wise phase addition.

    Binds two concepts into one composite that is quasi-orthogonal to both.
    """
    _check_pair(a, b)
    return [(x + y) % TWO_PI for x, y in zip(a, b)]


def unbind(memory: Vector, key: Vector) -> Vector:
    """Circular correlation: element-wise phase subtraction.

    Retrieves the value bound under ``key``: ``unbind(bind(a, b), a) ~= b``,
    up to the noise superposition adds.
    """
    _check_pair(memory, key)
    return [(x - y) % TWO_PI for x, y in zip(memory, key)]


def bundle(*vectors: Vector) -> Vector:
    """Superposition: the circular mean of the vectors, element-wise.

    Each phase is read as a unit vector e^(i*theta); the per-element resultants
    are summed and their angle taken. Unlike phase addition (which is just more
    binding), the mean keeps every input partially similar to the result, so
    unbinding recovers a component above the noise from the others. Capacity is
    about O(sqrt(dim)) items before similarity degrades (see snr_estimate).
    """
    if not vectors:
        raise ValueError("bundle needs at least one vector")
    dim = len(vectors[0])
    cos_sum = [0.0] * dim
    sin_sum = [0.0] * dim
    for v in vectors:
        _check_pair(vectors[0], v)
        for i, phase in enumerate(v):
            cos_sum[i] += math.cos(phase)
            sin_sum[i] += math.sin(phase)
    return [math.atan2(sin_sum[i], cos_sum[i]) % TWO_PI for i in range(dim)]


def similarity(a: Vector, b: Vector) -> float:
    """Phase cosine similarity in [-1, 1].

    1.0 for identical vectors, near 0.0 for unrelated ones, -1.0 for perfectly
    anti-correlated ones.
    """
    _check_pair(a, b)
    if not a:
        return 1.0
    return math.fsum(math.cos(x - y) for x, y in zip(a, b)) / len(a)


def encode_text(text: str, dim: int = 1024) -> Vector:
    """Bag-of-words vector: the bundle of each token's atom.

    Tokens are the lowercased whitespace split with surrounding punctuation
    stripped. Empty input maps to the reserved empty atom.
    """
    tokens = [token.strip(".,!?;:\"'()[]{}") for token in text.lower().split()]
    tokens = [t for t in tokens if t]
    if not tokens:
        return encode_atom(_EMPTY, dim)
    return bundle(*(encode_atom(token, dim) for token in tokens))


def encode_binding(content: str, entity: str, dim: int = 1024) -> Vector:
    """Content bound to a single entity, for exact algebraic recovery.

    ``unbind(encode_binding(c, e), encode_atom(e.lower())) == encode_text(c)``.
    Use this, not encode_fact, when you need to unbind the content back out.
    """
    return bind(encode_text(content, dim), encode_atom(entity.lower(), dim))


def encode_fact(content: str, entities: Sequence[str], dim: int = 1024) -> Vector:
    """Role-tagged bundle of content and entities, for similarity search.

    The content is bound to the content role; each entity to the entity role;
    all are bundled. Recovery is approximate (other components add noise); for
    zero-noise recovery use encode_binding with one entity.
    """
    role_content = encode_atom(_ROLE_CONTENT, dim)
    role_entity = encode_atom(_ROLE_ENTITY, dim)
    components = [bind(encode_text(content, dim), role_content)]
    for entity in entities:
        components.append(bind(encode_atom(entity.lower(), dim), role_entity))
    return bundle(*components)


def cleanup(probe: Vector, codebook: Sequence[Tuple[str, Vector]]) -> Tuple[str, float]:
    """Nearest atom in a codebook by phase cosine similarity.

    The clean-up memory step of HRR: a noisy unbinding result is snapped back to
    the closest clean vector. Returns the best (key, score); raises on an empty
    codebook.
    """
    best_key = ""
    best_score = -2.0
    for key, vector in codebook:
        score = similarity(probe, vector)
        if score > best_score:
            best_key, best_score = key, score
    if best_score < -1.0:
        raise ValueError("codebook is empty")
    return best_key, best_score


def phases_to_bytes(phases: Vector) -> bytes:
    """Serialise a phase vector in the hermes store format: b"HRR1" + float32 LE.

    Float32 holds the uint16-quantised phases without loss, so a vector read back
    with bytes_to_phases re-serialises to identical bytes.
    """
    return _HRR_MAGIC + struct.pack(f"<{len(phases)}f", *phases)


def bytes_to_phases(data: bytes) -> Vector:
    """Inverse of phases_to_bytes; reads the hermes holographic store's blobs.

    A b"HRR1" blob is float32. A blob without the magic is a legacy raw-float64
    vector, which older stores wrote and the plugin still reads; it is accepted
    here too. (The two are unambiguous except at dim=1, where the store never
    writes the magic for exactly this reason.)
    """
    if data[:4] == _HRR_MAGIC:
        body = data[4:]
        if len(body) % 4 != 0:
            raise ValueError(f"HRR1 body length {len(body)} is not a multiple of 4")
        return list(struct.unpack(f"<{len(body) // 4}f", body))
    if len(data) % 8 != 0:
        raise ValueError(f"not an HRR vector: no {_HRR_MAGIC!r} magic and length "
                         f"{len(data)} is not a float64 multiple")
    return list(struct.unpack(f"<{len(data) // 8}d", data))


def snr_estimate(dim: int, n_items: int) -> float:
    """Signal-to-noise estimate for holographic storage: sqrt(dim / n_items).

    Infinite when nothing is stored. Below 2.0 (n_items > dim / 4) retrieval
    errors grow likely, and a warning is logged.
    """
    if n_items <= 0:
        return float("inf")
    snr = math.sqrt(dim / n_items)
    if snr < 2.0:
        logger.warning(
            "HRR storage near capacity: SNR=%.2f (dim=%d, n_items=%d). "
            "Retrieval accuracy may degrade; raise dim or store fewer items.",
            snr, dim, n_items,
        )
    return snr
