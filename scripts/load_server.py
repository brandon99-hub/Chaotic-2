"""
The authority, started for a load test. Same application as backend/api_server.py;
only the proof verifier can be swapped, to compare the deployed command-line
verifier with a long-running one. Started by scripts/load_test.py; settings come
from the environment that script sets.

    python scripts/load_server.py --port 8199 --verifier cli
"""

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT / "backend"), str(ROOT)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--verifier", choices=("cli", "warm"), default="cli")
    arguments = parser.parse_args()

    import uvicorn

    import api_server

    verifier = None
    if arguments.verifier == "warm":
        from bench_prover import PersistentVerifier
        verifier = PersistentVerifier(workers=os.cpu_count() or 4)
    app = api_server.create_app(proof_verifier=verifier)
    uvicorn.run(app, host="127.0.0.1", port=arguments.port, log_level="warning")


if __name__ == "__main__":
    main()
