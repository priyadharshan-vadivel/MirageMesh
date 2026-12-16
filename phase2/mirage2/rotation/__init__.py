"""Rotation: per-layer logic (rendering, parsing, sample events) and the engine."""
from importlib import import_module

from .. import schema


def layer_logic(layer: str):
    """The module holding the pure logic of one layer (network/system/software/data)."""
    if layer not in schema.LAYERS:
        raise ValueError(f"unknown layer {layer!r}")
    return import_module(f"{__name__}.{layer}")
