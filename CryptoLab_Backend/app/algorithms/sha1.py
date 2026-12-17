"""Backward-compatible imports for the shared hashing module."""
from app.algorithms.hashes import _sha1_core, _to_bytes, sha1

__all__ = ["sha1", "_sha1_core", "_to_bytes"]
