"""HRR algebra is tested by its invariants, not frozen values: determinism, the
bind/unbind recovery law, bundle capacity, and byte-exact serialisation."""
from __future__ import annotations

import math
import struct

import pytest

from freehand import hrr


def test_encode_atom_is_deterministic_and_in_range():
    a = hrr.encode_atom("kaguya")
    b = hrr.encode_atom("kaguya")
    assert a == b
    assert len(a) == 1024
    assert all(0.0 <= p < hrr.TWO_PI for p in a)


def test_encode_atom_respects_dim_and_differs_by_word():
    assert len(hrr.encode_atom("x", dim=40)) == 40
    assert hrr.encode_atom("alpha", dim=64) != hrr.encode_atom("beta", dim=64)


def test_encode_atom_rejects_nonpositive_dim():
    with pytest.raises(ValueError):
        hrr.encode_atom("x", dim=0)


def test_self_similarity_is_one_and_unrelated_is_near_zero():
    a = hrr.encode_atom("space")
    assert hrr.similarity(a, a) == pytest.approx(1.0)
    b = hrr.encode_atom("totally-unrelated-token")
    assert abs(hrr.similarity(a, b)) < 0.1


def test_bind_is_quasi_orthogonal_to_its_inputs():
    a = hrr.encode_atom("hair")
    b = hrr.encode_atom("cards")
    bound = hrr.bind(a, b)
    assert abs(hrr.similarity(bound, a)) < 0.1
    assert abs(hrr.similarity(bound, b)) < 0.1


def test_unbind_recovers_the_bound_value_exactly():
    a = hrr.encode_atom("key")
    b = hrr.encode_atom("value")
    recovered = hrr.unbind(hrr.bind(a, b), a)
    assert hrr.similarity(recovered, b) == pytest.approx(1.0)


def test_bundle_lets_unbind_recover_a_component_above_noise():
    c1, e1 = hrr.encode_atom("content-one"), hrr.encode_atom("entity-one")
    c2, e2 = hrr.encode_atom("content-two"), hrr.encode_atom("entity-two")
    memory = hrr.bundle(hrr.bind(c1, e1), hrr.bind(c2, e2))
    recovered = hrr.unbind(memory, e1)
    # The target component stands out from the distractor.
    assert hrr.similarity(recovered, c1) > hrr.similarity(recovered, c2)
    assert hrr.similarity(recovered, c1) > 0.3


def test_encode_binding_recovers_its_content():
    content = "closest player owns the island"
    recovered = hrr.unbind(
        hrr.encode_binding(content, "Island"),
        hrr.encode_atom("island"),
    )
    # Single clean binding: the content comes back whole.
    assert hrr.similarity(recovered, hrr.encode_text(content)) == pytest.approx(1.0)


def test_encode_text_is_order_invariant_and_handles_empty():
    assert hrr.encode_text("alpha beta") == hrr.encode_text("beta alpha")
    assert hrr.encode_text("  ") == hrr.encode_atom("__hrr_empty__")
    # Punctuation is stripped, so these tokenise the same.
    assert hrr.encode_text("hello, world!") == hrr.encode_text("hello world")


def test_encode_fact_recovers_its_entity_against_a_codebook():
    fact = hrr.encode_fact("owns the island", ["Makima", "Kaguya"])
    role = hrr.encode_atom("__hrr_role_entity__")
    probe = hrr.unbind(fact, role)
    codebook = [(name, hrr.encode_atom(name.lower())) for name in ("Makima", "Kaguya", "Pato")]
    key, score = hrr.cleanup(probe, codebook)
    # A bound entity is recovered; the distractor "Pato" (never stored) is not.
    assert key in {"Makima", "Kaguya"}
    assert score > hrr.similarity(probe, hrr.encode_atom("pato"))


def test_cleanup_picks_the_exact_match_and_rejects_empty():
    atoms = [(w, hrr.encode_atom(w)) for w in ("red", "green", "blue")]
    key, score = hrr.cleanup(hrr.encode_atom("green"), atoms)
    assert key == "green"
    assert score == pytest.approx(1.0)
    with pytest.raises(ValueError):
        hrr.cleanup(hrr.encode_atom("x"), [])


def test_mismatched_lengths_are_rejected():
    short, long = hrr.encode_atom("a", dim=16), hrr.encode_atom("b", dim=32)
    for op in (hrr.bind, hrr.unbind, hrr.similarity):
        with pytest.raises(ValueError):
            op(short, long)
    with pytest.raises(ValueError):
        hrr.bundle(short, long)
    with pytest.raises(ValueError):
        hrr.bundle()


def test_serialisation_uses_the_hermes_store_layout():
    v = hrr.encode_atom("serialise-me")
    data = hrr.phases_to_bytes(v)
    # b"HRR1" magic + one float32 per element, matching the hermes holographic store.
    assert data[:4] == b"HRR1"
    assert len(data) == 4 + len(v) * 4
    # Decoded phases match within float32 precision, and re-encode byte-exact.
    back = hrr.bytes_to_phases(data)
    assert len(back) == len(v)
    assert all(abs(a - b) < 1e-6 for a, b in zip(back, v))
    assert hrr.phases_to_bytes(back) == data


def test_bytes_to_phases_reads_legacy_float64_blobs():
    # Older hermes stores wrote raw little-endian float64 with no magic.
    v = hrr.encode_atom("legacy-vector", dim=8)
    legacy = struct.pack("<8d", *v)
    assert legacy[:4] != b"HRR1"
    assert hrr.bytes_to_phases(legacy) == v            # float64 is exact


def test_bytes_to_phases_rejects_bad_input():
    with pytest.raises(ValueError):
        hrr.bytes_to_phases(b"\x00\x00\x00")           # no magic, not a float64 multiple
    with pytest.raises(ValueError):
        hrr.bytes_to_phases(b"HRR1\x00\x00")           # magic, body not a float32 multiple


def test_snr_estimate_thresholds():
    assert hrr.snr_estimate(1024, 0) == float("inf")
    assert hrr.snr_estimate(1024, 16) == pytest.approx(8.0)
    # n_items > dim / 4 drops SNR below 2.0.
    assert hrr.snr_estimate(1024, 400) < 2.0
    assert hrr.snr_estimate(1024, 256) == pytest.approx(2.0)


def test_phase_byte_layout_matches_reference_quantisation():
    # First phase of atom "a" block 0: low uint16 of sha256("a:0"), scaled.
    import hashlib
    import struct
    digest = hashlib.sha256(b"a:0").digest()
    first_u16 = struct.unpack("<16H", digest)[0]
    expected = first_u16 * (hrr.TWO_PI / 65536.0)
    assert hrr.encode_atom("a")[0] == expected
    assert 0.0 <= expected < hrr.TWO_PI
    assert math.isfinite(expected)
