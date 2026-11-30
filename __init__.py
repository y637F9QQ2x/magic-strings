try:
    from .magic_strings.plugin import register as _r

    _r()
except ImportError:
    pass
