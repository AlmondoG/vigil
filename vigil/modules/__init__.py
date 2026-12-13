from __future__ import annotations

from collections import OrderedDict

MODULE_REGISTRY: OrderedDict[str, type] = OrderedDict()


def register_module(cls):
    MODULE_REGISTRY[cls.name] = cls
    return cls
