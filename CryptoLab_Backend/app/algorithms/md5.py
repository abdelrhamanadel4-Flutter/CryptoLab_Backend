"""Backward-compatible imports for the shared hashing module."""
from app.algorithms.hashes import _md5_core, _to_bytes, md5

__all__ = ["md5", "_md5_core", "_to_bytes"]
