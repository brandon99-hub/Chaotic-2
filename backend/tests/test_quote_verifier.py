import ctypes
import os
import sys

import pytest

from quote_verifier import QuoteError, changed_pcrs, verify_quote
from sim_tpm import ATTRIBUTES, SimulatedTpm

NONCE = b"\x42" * 32


@pytest.fixture(scope="module")
def tpm():
    return SimulatedTpm()


def verify(tpm, quote, nonce=NONCE, baseline=None, public=None):
    return verify_quote(quote, public_area=public or tpm.public_area,
                        qualifying_data=nonce, baseline=baseline)


def reason(callable_):
    with pytest.raises(QuoteError) as error:
        callable_()
    return error.value.reason


def test_good_quote_returns_pcrs(tpm):
    quote = tpm.quote(NONCE)
    assert verify(tpm, quote) == quote["pcrs"]
    assert verify(tpm, quote, baseline=quote["pcrs"]) == quote["pcrs"]


def test_quote_for_another_challenge_is_rejected(tpm):
    assert reason(lambda: verify(tpm, tpm.quote(b"\x00" * 32))) == "wrong_challenge"


def test_signature_from_another_key_is_rejected(tpm):
    other = SimulatedTpm()
    assert reason(lambda: verify(tpm, other.quote(NONCE))) == "bad_signature"


def test_altered_attestation_is_rejected(tpm):
    quote = tpm.quote(NONCE)
    quote["attest"] = quote["attest"][:-2] + ("00" if quote["attest"][-2:] != "00" else "01")
    assert reason(lambda: verify(tpm, quote)) == "bad_signature"


def test_reported_pcrs_must_match_signed_digest(tpm):
    quote = tpm.quote(NONCE)
    quote["pcrs"]["0"] = "ff" * 32
    assert reason(lambda: verify(tpm, quote)) == "pcr_digest_mismatch"


def test_changed_boot_state_is_rejected(tpm):
    baseline = tpm.quote(NONCE)["pcrs"]
    original = tpm.pcrs[7]
    tpm.pcrs[7] = b"\x07" * 32
    try:
        assert reason(lambda: verify(tpm, tpm.quote(NONCE), baseline=baseline)) == "pcr_mismatch"
        with pytest.raises(QuoteError) as caught:
            verify(tpm, tpm.quote(NONCE), baseline=baseline)
        assert caught.value.changed == ["7"]
        assert caught.value.values["7"] == "07" * 32
    finally:
        tpm.pcrs[7] = original


def test_changed_pcrs_lists_differences_in_number_order():
    assert changed_pcrs({"0": "a", "2": "b", "10": "c"}, {"0": "a", "2": "x", "10": "y"}) == ["2", "10"]
    assert changed_pcrs({"0": "a", "7": "b"}, {"0": "a"}) == ["7"]
    assert changed_pcrs({"0": "a"}, {"0": "a"}) == []


def test_missing_pcr_is_rejected(tpm):
    assert reason(lambda: verify(tpm, tpm.quote(NONCE, pcr_indices=(0, 1, 2, 3)))) == "wrong_pcr_set"


def test_incomplete_baseline_is_rejected(tpm):
    quote = tpm.quote(NONCE)
    baseline = {k: v for k, v in quote["pcrs"].items() if k != "7"}
    assert reason(lambda: verify(tpm, quote, baseline=baseline)) == "pcr_mismatch"


@pytest.mark.parametrize("change", [{"magic": 0x12345678}, {"kind": 0x8017}])
def test_only_tpm_quote_structures_are_accepted(tpm, change):
    assert reason(lambda: verify(tpm, tpm.quote(NONCE, **change))) == "not_a_quote"


@pytest.mark.parametrize("bit", [0x00000002, 0x00010000, 0x00040000, 0x00000010, 0x00000020])
def test_key_without_required_attribute_is_rejected(bit):
    weak = SimulatedTpm(attributes=ATTRIBUTES & ~bit)
    assert reason(lambda: verify(weak, weak.quote(NONCE))) == "unsuitable_key"


def test_garbage_is_rejected_cleanly(tpm):
    for quote in ({}, {"attest": "zz", "signature": "", "pcrs": {}},
                  {"attest": "00", "signature": "00", "pcrs": {"0": "00"}}):
        with pytest.raises(QuoteError):
            verify(tpm, quote)
    with pytest.raises(QuoteError):
        verify(tpm, tpm.quote(NONCE), public=b"\x00\x01")


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows TPM Base Services")
def test_quote_from_this_machines_tpm_verifies():
    from tpm2 import STORAGE_ROOT_KEY, Tpm, TpmError, attestation_key_template

    nonce = os.urandom(32)
    try:
        with Tpm() as device:
            private, public = device.create(STORAGE_ROOT_KEY, attestation_key_template())
            handle = device.load(STORAGE_ROOT_KEY, private, public)
            pcrs = device.pcr_read((0, 1, 2, 3, 7))
            attest, signature = device.quote(handle, nonce, pcrs)
            device.flush(handle)
    except (TpmError, OSError, ctypes.ArgumentError) as error:
        pytest.skip(f"no usable TPM: {error}")

    quote = {
        "attest": attest.hex(),
        "signature": signature.hex(),
        "pcrs": {str(i): value.hex() for i, value in pcrs.items()},
    }
    assert verify_quote(quote, public_area=public, qualifying_data=nonce, baseline=None) == quote["pcrs"]


def test_pin_protected_keys():
    from quote_verifier import pin_protected
    from sim_tpm import ATTRIBUTES, OLD_ATTRIBUTES
    assert pin_protected(SimulatedTpm().public_area)
    assert not pin_protected(SimulatedTpm(OLD_ATTRIBUTES).public_area)            # no lockout
    assert not pin_protected(SimulatedTpm(ATTRIBUTES & ~0x40).public_area)        # policy only
    assert not pin_protected(SimulatedTpm(policy=bytes(range(1, 33))).public_area)  # a policy could stand in
    assert not pin_protected(bytes.fromhex("0001"))
