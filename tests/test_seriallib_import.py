import importlib


def test_seriallib_imports():
    # edl.py imports serial_class at module level, so an import error here
    # breaks every edl invocation.
    module = importlib.import_module("edlclient.Library.Connection.seriallib")
    assert hasattr(module, "serial_class")
