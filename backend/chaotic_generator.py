"""
Random bytes conditioned through the 6D chaotic system of

    S. J. Mohammed and S. A. Mehdi, "Web application authentication using ZKP
    and novel 6D chaotic system", IJEECS 20(3), 2020, pp. 1522-1529, eq. (1).

Security rests on the operating system's random generator: every output block
hashes the chaotic state together with fresh os.urandom bytes. The chaotic
system adds an independent mixing input; it is not relied on for secrecy.
"""

import hashlib
import math
import os
import secrets
import struct
import threading

# Parameters and initial conditions as published.
A, B, C, D, E, F, G, H, I, J, K = 10.2, 12.0, 5.1, 30.0, 2.5, 2.0, 5.0, 0.5, 10.0, 17.0, 4.0
PAPER_INITIAL_STATE = (0.5, 2.0, 1.5, 6.0, 0.4, 1.0)

STEP = 0.002            # RK4 time step
_WARM_UP = 2_000        # steps discarded after seeding
_STEPS_PER_BLOCK = 50
_LIMIT = 1e6            # far outside the attractor: integration has failed


def derivative(state):
    x1, x2, x3, x4, x5, x6 = state
    sin = math.sin
    return (
        -A * x1 + B * x2 - x5 + x6 * sin(x4),
        -C * x2 + D * x1 - E * x1 * x3 - x1 * sin(x5),
        -F * x3 + x1 * x2 + x4 * sin(x1),
        -x4 - x2 * x3 - G * x1 * sin(x6),
        -x5 - H * x3 + I * x3 * sin(x2),
        -J * x6 - K * x3 * x4 + x2 * sin(x3),
    )


def rk4_step(state, dt):
    k1 = derivative(state)
    k2 = derivative(tuple(x + 0.5 * dt * k for x, k in zip(state, k1)))
    k3 = derivative(tuple(x + 0.5 * dt * k for x, k in zip(state, k2)))
    k4 = derivative(tuple(x + dt * k for x, k in zip(state, k3)))
    return tuple(
        x + dt / 6.0 * (a + 2 * b + 2 * c + d)
        for x, a, b, c, d in zip(state, k1, k2, k3, k4)
    )


def _seeded_state():
    """The published initial state, each coordinate moved by up to +/-0.5."""
    return tuple(
        value + (secrets.randbits(53) / 2**53 - 0.5)
        for value in PAPER_INITIAL_STATE
    )


class ChaoticGenerator:
    """Thread-safe source of random bytes."""

    def __init__(self, initial_state=None):
        self._lock = threading.Lock()
        self._counter = 0
        self._state = tuple(initial_state) if initial_state else _seeded_state()
        self._advance(_WARM_UP)

    def _advance(self, steps):
        state = self._state
        try:
            for _ in range(steps):
                state = rk4_step(state, STEP)
        except (OverflowError, ValueError):
            state = (math.inf,) * 6
        if not all(math.isfinite(x) and abs(x) < _LIMIT for x in state):
            self._state = _seeded_state()
            self._advance(_WARM_UP)
            return
        self._state = state

    def random_bytes(self, length: int) -> bytes:
        output = bytearray()
        with self._lock:
            while len(output) < length:
                self._advance(_STEPS_PER_BLOCK)
                self._counter += 1
                output += hashlib.sha256(
                    b"chaotic-rng-v1"
                    + struct.pack(">Q6d", self._counter, *self._state)
                    + os.urandom(32)
                ).digest()
        return bytes(output[:length])

    def token_hex(self, length: int = 32) -> str:
        return self.random_bytes(length).hex()
