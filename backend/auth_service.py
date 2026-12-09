"""
Authentication rules.

Every operation answers one single-use challenge with two proofs that both
cover binding(purpose, user, site origin, challenge):
  * a Groth16 proof of knowledge of the password-derived secret, and
  * a TPM quote from the device, made with a key that needs the PC's PIN.

The password-derived secret needs the authority's help: with each challenge
the authority applies the user's OPRF key (RFC 9497) to a blinded copy of the
password. Without that key, salts and stored commitments are not enough to
test password guesses, so every guess has to come through the rate-limited
challenge route.

The authority trusts its only caller, the Frappe app, to have verified that the
person asking to enroll, reset, list or revoke controls the user's mailbox.
"""

import hashlib
import hmac
import threading
import time
from collections import defaultdict, deque

import diskcache

import db_store
import oprf
from chaotic_generator import ChaoticGenerator
from protocol import KDF_ITERATIONS, KDF_SCHEME, PURPOSES, SNARK_FIELD, binding, binding_field
from quote_verifier import QuoteError, changed_pcrs, device_id, pin_protected, verify_quote
from srs.ledger import TransparencyLedger

CHALLENGE_TTL = {"login": 120, "enroll": 300, "reset": 300}
CHALLENGES_PER_MINUTE = 20


class AuthError(Exception):
    """
    `error` is shown to the caller; `reason` is recorded. `detail` goes only to
    the Frappe app (which decides what reaches the browser) and to the ledger.
    """

    def __init__(self, error: str, reason: str = None, status: int = 401, detail: dict = None):
        super().__init__(error)
        self.error, self.reason, self.status = error, reason or error, status
        self.detail = detail or {}


def _denied(reason):
    return AuthError("denied", reason)


def normalise_user(user: str) -> str:
    user = (user or "").strip().lower()
    if not 3 <= len(user) <= 254 or any(ord(c) < 33 for c in user):
        raise AuthError("invalid_request", status=400)
    return user


class AuthService:
    def __init__(self, settings, proof_verifier):
        self.settings = settings
        self.verify_proof = proof_verifier
        self.rng = ChaoticGenerator()
        self.challenges = diskcache.Cache(str(settings.data_dir / "challenges"))
        self.ledger = TransparencyLedger(str(settings.data_dir / "transparency_ledger.jsonl"))
        self._recent = defaultdict(deque)
        self._lock = threading.Lock()

    # -- challenges ---------------------------------------------------------

    def _rate_limit(self, user, client):
        """
        Count per user and per caller address, so one person's requests do not
        use up another's allowance for the same account.
        """
        now = time.monotonic()
        with self._lock:
            if len(self._recent) > 10_000:
                self._recent = defaultdict(deque, {
                    key: times for key, times in self._recent.items() if times and now - times[-1] < 60
                })
            times = self._recent[(user, client)]
            while times and now - times[0] > 60:
                times.popleft()
            if len(times) >= CHALLENGES_PER_MINUTE:
                raise AuthError("rate_limited", status=429)
            times.append(now)

    def _placeholder_salt(self, user):
        """Stable per user, so unknown users are indistinguishable at login."""
        return hmac.new(self.settings.api_key.encode(), f"salt:{user}".encode(),
                        hashlib.sha256).hexdigest()[:32]

    def _evaluate(self, user, blinded):
        """The user's OPRF key applied to the browser's blinded password."""
        try:
            point = bytes.fromhex(blinded) if isinstance(blinded, str) else b""
            return oprf.blind_evaluate(oprf.user_key(self.settings.oprf_seed, user), point).hex()
        except (ValueError, oprf.OprfError):
            raise AuthError("invalid_request", status=400)

    def new_challenge(self, user, purpose, client="", blinded=None):
        """
        `client` is the address of the person asking, as the Frappe app saw it.
        `blinded` is the browser's blinded password (hex, compressed P-256 point).
        """
        user = normalise_user(user)
        if purpose not in PURPOSES:
            raise AuthError("invalid_request", status=400)
        self._rate_limit(user, client)
        # Known and unknown users get the same treatment, so this does not say who exists.
        evaluated = self._evaluate(user, blinded)

        account = db_store.get_account(user)
        if account and purpose != "reset":
            salt = account["salt"]
        elif purpose == "login":
            salt = self._placeholder_salt(user)
        else:
            salt = self.rng.token_hex(16)

        challenge_id, challenge = self.rng.token_hex(16), self.rng.token_hex(32)
        record = {"user": user, "purpose": purpose, "challenge": challenge, "salt": salt}
        self.challenges.set(challenge_id, record, expire=CHALLENGE_TTL[purpose])

        response = {
            "challenge_id": challenge_id,
            "challenge": challenge,
            "user": user,
            "purpose": purpose,
            "salt": salt,
            "kdf": KDF_SCHEME,
            "kdf_iterations": KDF_ITERATIONS,
            "evaluated": evaluated,
            "binding_field": binding_field(
                binding(purpose, user, self.settings.site_origin, challenge)),
        }
        if purpose != "login":
            response["registered"] = account is not None
        return response

    def _consume(self, challenge_id, purpose):
        """Remove the challenge before checking anything: it is single use."""
        record = self.challenges.pop(str(challenge_id), default=None)
        if not record or record["purpose"] != purpose:
            raise AuthError("challenge_expired")
        record["binding"] = binding(purpose, record["user"], self.settings.site_origin,
                                    record["challenge"])
        return record

    # -- proof checks -------------------------------------------------------

    @staticmethod
    def _public_area(quote):
        try:
            return bytes.fromhex(quote["public"])
        except (KeyError, TypeError, ValueError):
            raise _denied("malformed_quote")

    @staticmethod
    def _check_quote(quote, public_area, record, baseline):
        try:
            return verify_quote(quote, public_area=public_area,
                                qualifying_data=record["binding"], baseline=baseline)
        except QuoteError as error:
            if error.reason == "pcr_mismatch":
                # Reached only after the enrolled key signed this challenge.
                raise AuthError("pcr_mismatch", detail={"changed_pcrs": error.changed,
                                                        "reported": error.values})
            raise _denied(error.reason)

    def _check_proof(self, proof, public_signals, record, commitment=None):
        """Return the commitment the valid proof is about."""
        if not (isinstance(public_signals, list) and len(public_signals) == 2
                and all(isinstance(s, str) and s.isdigit() and len(s) <= 78 for s in public_signals)):
            raise _denied("malformed_signals")
        claimed, bound = public_signals
        if bound != binding_field(record["binding"]):
            raise _denied("proof_for_another_challenge")
        if not 0 < int(claimed) < SNARK_FIELD:
            raise _denied("commitment_out_of_range")
        if commitment is not None and not hmac.compare_digest(claimed, commitment):
            raise _denied("wrong_password")
        if not self.verify_proof(proof, public_signals):
            raise _denied("invalid_proof")
        return claimed

    # -- operations ---------------------------------------------------------

    def _run(self, event, challenge_id, purpose, action):
        started = time.perf_counter()
        record = self._consume(challenge_id, purpose)
        user = record["user"]
        try:
            result = action(record)
        except AuthError as error:
            self._record(user, event, False, error.reason, started, error.detail.get("device_id"),
                         error.detail.get("changed_pcrs"))
            raise
        self._record(user, event, True, None, started, result.get("device_id"),
                     result.get("baseline_changed"))
        return {"success": True, "user": user, **result}

    def _record(self, user, event, success, reason, started, device=None, changed=None):
        latency = (time.perf_counter() - started) * 1000
        db_store.add_event(user, event, success, reason, latency)
        entry = {"user_id": user, "success": success, "reason": reason, "device_id": device}
        if changed:
            entry["changed_pcrs"] = list(changed)
        self.ledger.append_entry(event, entry)

    def login(self, challenge_id, proof, public_signals, quote):
        def action(record):
            user = record["user"]
            identifier = device_id(self._public_area(quote))
            account = db_store.get_account(user)
            device = db_store.get_device(user, identifier)
            if not account or not device:
                raise _denied("unknown_user_or_device")
            if device["status"] not in ("active", "held", "released"):
                raise _denied("revoked_device")
            public_area = bytes.fromhex(device["public_area"])
            if device["status"] == "held":
                # Say so only to the PC itself, after its key has signed.
                self._check_quote(quote, public_area, record, None)
                raise AuthError("device_on_hold", status=403, detail={"device_id": identifier})
            try:
                self._check_quote(quote, public_area, record, device["pcr_baseline"])
            except AuthError as error:
                if error.error == "pcr_mismatch":
                    changed = error.detail["changed_pcrs"]
                    held = db_store.hold_device(user, identifier, changed, error.detail["reported"])
                    # `alert`: put on hold just now, so Frappe emails once per hold.
                    error.detail = {"user": user, "device_id": identifier, "label": device["label"],
                                    "changed_pcrs": changed, "held": device["status"] == "active",
                                    "alert": held}
                raise
            if account["kdf"] != KDF_SCHEME or not pin_protected(public_area):
                # Set up before the OPRF and PIN keys: the browser can no longer
                # derive the old secret, and the old key signs without a PIN.
                raise AuthError("set_up_again_needed", status=409, detail={"device_id": identifier})
            self._check_proof(proof, public_signals, record, account["commitment"])
            db_store.touch_device(user, identifier)
            return {"device_id": identifier}

        return self._run("login", challenge_id, "login", action)

    def enroll(self, challenge_id, proof, public_signals, quote, label):
        """First device sets the password; later calls must prove it."""
        def action(record):
            account = db_store.get_account(record["user"])
            if account and account["salt"] != record["salt"]:
                raise _denied("account_changed_since_challenge")
            if account and account["kdf"] != KDF_SCHEME:
                # The old password cannot be proved any more; "forgot password" sets it again.
                raise AuthError("set_up_again_needed", status=409)
            return self._save(record, proof, public_signals, quote, label,
                              expected=account["commitment"] if account else None)

        return self._run("enroll", challenge_id, "enroll", action)

    def reset(self, challenge_id, proof, public_signals, quote, label):
        """New password; every previously enrolled device is revoked."""
        def action(record):
            if not db_store.get_account(record["user"]):
                raise _denied("unknown_user_or_device")
            return self._save(record, proof, public_signals, quote, label,
                              expected=None, reset=True)

        return self._run("reset", challenge_id, "reset", action)

    def _save(self, record, proof, public_signals, quote, label, *, expected, reset=False):
        public_area = self._public_area(quote)
        pcrs = self._check_quote(quote, public_area, record, None)
        if not pin_protected(public_area):
            # An agent from before 2.0: its key signs without a PIN.
            raise AuthError("agent_update_needed", status=409)
        identifier = device_id(public_area)
        before = db_store.get_device(record["user"], identifier)
        if before and before["status"] == "held":
            # Its start-up state changed; an administrator has to release it first.
            raise AuthError("device_on_hold", status=403, detail={"device_id": identifier})
        commitment = self._check_proof(proof, public_signals, record, expected)
        name = " ".join(str(label or "").split())[:64] or "Unnamed PC"
        db_store.save_enrollment(record["user"], record["salt"], commitment, identifier,
                                 name, public_area.hex(), pcrs, kdf=KDF_SCHEME, reset=reset)
        result = {"device_id": identifier}
        if before and before["status"] != "revoked":
            # A known PC set up again: say which start-up values the new baseline changes.
            result["baseline_changed"] = changed_pcrs(before["pcr_baseline"], pcrs)
        return result

    def devices(self, user):
        return db_store.list_devices(normalise_user(user))

    def revoke(self, user, identifier):
        user = normalise_user(user)
        device = db_store.get_device(user, identifier)
        if device and device["status"] == "held":
            # It cannot sign in while held; revoking would let it be set up again unchecked.
            raise AuthError("device_on_hold", status=409)
        if not db_store.revoke_device(user, identifier):
            raise AuthError("not_found", status=404)
        self._record(user, "revoke", True, None, time.perf_counter(), identifier)
        return {"success": True}

    def held(self):
        return db_store.held_devices()

    def release(self, user, identifier, by):
        user = normalise_user(user)
        if not db_store.release_device(user, identifier, str(by or "")[:140]):
            raise AuthError("not_found", status=404)
        db_store.add_event(user, "release", True)
        self.ledger.append_entry("release", {"user_id": user, "success": True, "reason": None,
                                             "device_id": identifier,
                                             "released_by": str(by or "")[:140]})
        return {"success": True}
