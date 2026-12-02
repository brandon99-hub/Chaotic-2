"""
Measurements of the 6D system for the report.

    python scripts/chaos_analysis.py

1. Lyapunov exponent spectrum (QR method), to compare with the paper.
2. Three NIST SP 800-22 tests on RAW bits taken from the trajectory, with no
   hashing and no operating-system randomness. The generator's output is
   SHA-256 conditioned and would pass whatever the chaotic system did, so
   testing it would say nothing about the system.
"""

import math
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from chaotic_generator import PAPER_INITIAL_STATE, STEP, rk4_step  # noqa: E402

PAPER_EXPONENTS = (4.72625, 1.06765, -1.26405, -4.89365, -14.9575, -21.0403)


def settle(state, steps=10_000):
    for _ in range(steps):
        state = rk4_step(state, STEP)
    return state


def lyapunov_spectrum(steps=100_000, gap=1e-7):
    state = settle(PAPER_INITIAL_STATE)
    basis = np.eye(6) * gap
    totals = np.zeros(6)
    for _ in range(steps):
        following = rk4_step(state, STEP)
        spread = np.column_stack([
            np.subtract(rk4_step(tuple(np.add(state, basis[:, j])), STEP), following)
            for j in range(6)
        ])
        state = following
        q, r = np.linalg.qr(spread)
        totals += np.log(np.abs(np.diag(r)) / gap)
        basis = q * gap
    return totals / (steps * STEP)


def raw_bits(count, interval):
    """The low byte of each coordinate, scaled by 10^10, every `interval` steps."""
    state = settle(PAPER_INITIAL_STATE)
    bits = []
    while len(bits) < count:
        for _ in range(interval):
            state = rk4_step(state, STEP)
        for value in state:
            byte = int(abs(value) * 1e10) & 0xFF
            bits.extend((byte >> shift) & 1 for shift in range(8))
    return np.array(bits[:count])


def frequency_test(bits):
    total = abs(int(2 * bits.sum()) - len(bits))
    return math.erfc(total / math.sqrt(2 * len(bits)))


def block_frequency_test(bits, block=128):
    blocks = len(bits) // block
    ratios = bits[:blocks * block].reshape(blocks, block).mean(axis=1)
    chi_square = 4 * block * float(((ratios - 0.5) ** 2).sum())
    return _upper_gamma_regularised(blocks / 2, chi_square / 2)


def runs_test(bits):
    n, pi = len(bits), float(bits.mean())
    if abs(pi - 0.5) >= 2 / math.sqrt(n):
        return 0.0
    runs = 1 + int((bits[1:] != bits[:-1]).sum())
    return math.erfc(abs(runs - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))


def _upper_gamma_regularised(a, x):
    """Q(a, x), by series below a+1 and continued fraction above."""
    log_term = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1:
        term = total = 1 / a
        for n in range(1, 10_000):
            term *= x / (a + n)
            total += term
            if term < total * 1e-15:
                break
        return 1 - total * math.exp(log_term)
    b, c = x + 1 - a, 1e300
    d = h = 1 / b
    for n in range(1, 10_000):
        an = -n * (n - a)
        b += 2
        d = 1 / ((an * d + b) or 1e-300)
        c = (b + an / c) or 1e-300
        h *= d * c
        if abs(d * c - 1) < 1e-15:
            break
    return math.exp(log_term) * h


def main():
    print("Lyapunov exponents")
    measured = lyapunov_spectrum()
    print("  measured:", ", ".join(f"{value:8.3f}" for value in sorted(measured, reverse=True)))
    print("  paper:   ", ", ".join(f"{value:8.3f}" for value in PAPER_EXPONENTS))
    print(f"  sum measured {measured.sum():.2f}, paper {sum(PAPER_EXPONENTS):.2f}")

    interval, count = 50, 200_000
    print(f"Statistical tests on {count:,} raw bits, sampled every {interval} steps (pass: p >= 0.01)")
    bits = raw_bits(count, interval)
    for name, test in (("frequency", frequency_test), ("block frequency", block_frequency_test),
                       ("runs", runs_test)):
        p = test(bits)
        print(f"  {name:16s} p = {p:.4f}  {'pass' if p >= 0.01 else 'FAIL'}")


if __name__ == "__main__":
    main()
