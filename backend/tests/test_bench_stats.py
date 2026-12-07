"""The statistics the benchmark report is built on."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from bench_stats import percentile, summarise  # noqa: E402


def test_nearest_rank_percentiles():
    samples = list(range(1, 101))           # 1..100
    assert percentile(samples, 0.50) == 50
    assert percentile(samples, 0.95) == 95
    assert percentile(samples, 0.99) == 99
    assert percentile([7], 0.95) == 7


def test_order_of_samples_does_not_matter():
    assert percentile([5, 1, 4, 2, 3], 0.95) == 5


def test_summary_fields():
    summary = summarise([10, 20, 30, 40])
    assert summary["n"] == 4 and summary["median"] == 25
    assert summary["min"] == 10 and summary["max"] == 40 and summary["p95"] == 40
    assert summary["mean"] == 25


def test_empty_samples_are_refused():
    with pytest.raises(ValueError):
        percentile([], 0.5)
