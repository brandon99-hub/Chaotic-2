"""The generator must implement the system of Mohammed & Mehdi (2020), eq. (1)."""

import math

import pytest

import chaotic_generator as cg


def test_derivative_matches_published_equations():
    x1, x2, x3, x4, x5, x6 = state = (0.5, 2.0, 1.5, 6.0, 0.4, 1.0)
    s = math.sin
    expected = (
        -10.2 * x1 + 12 * x2 - x5 + x6 * s(x4),
        -5.1 * x2 + 30 * x1 - 2.5 * x1 * x3 - x1 * s(x5),
        -2 * x3 + x1 * x2 + x4 * s(x1),
        -x4 - x2 * x3 - 5 * x1 * s(x6),
        -x5 - 0.5 * x3 + 10 * x3 * s(x2),
        -17 * x6 - 4 * x3 * x4 + x2 * s(x3),
    )
    assert cg.derivative(state) == pytest.approx(expected)


def test_trajectory_stays_bounded():
    state = cg.PAPER_INITIAL_STATE
    for _ in range(100_000):
        state = cg.rk4_step(state, cg.STEP)
        assert all(abs(value) < 500 for value in state)


def test_largest_lyapunov_exponent_is_positive():
    state = cg.PAPER_INITIAL_STATE
    for _ in range(5_000):
        state = cg.rk4_step(state, cg.STEP)

    gap = 1e-8
    other = (state[0] + gap,) + state[1:]
    total, steps = 0.0, 40_000
    for _ in range(steps):
        state = cg.rk4_step(state, cg.STEP)
        other = cg.rk4_step(other, cg.STEP)
        distance = math.dist(state, other)
        total += math.log(distance / gap)
        other = tuple(a + (b - a) * gap / distance for a, b in zip(state, other))

    assert total / (steps * cg.STEP) > 1.0


def test_many_calls_never_fail_or_repeat():
    generator = cg.ChaoticGenerator()
    outputs = {generator.random_bytes(16) for _ in range(2_000)}
    assert len(outputs) == 2_000


def test_requested_length_is_honoured():
    generator = cg.ChaoticGenerator()
    for length in (1, 16, 32, 33, 100):
        assert len(generator.random_bytes(length)) == length


def test_same_start_state_still_gives_different_output():
    first = cg.ChaoticGenerator(initial_state=cg.PAPER_INITIAL_STATE)
    second = cg.ChaoticGenerator(initial_state=cg.PAPER_INITIAL_STATE)
    assert first.random_bytes(32) != second.random_bytes(32)


def test_non_finite_state_is_reseeded():
    generator = cg.ChaoticGenerator()
    generator._state = (float("nan"),) * 6
    assert len(generator.random_bytes(32)) == 32
    assert all(math.isfinite(value) for value in generator._state)
