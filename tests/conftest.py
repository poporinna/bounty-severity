"""Windows compatibility shim for genlayer-test direct mode.

The current loader unlinks its temporary stdin file while fd 0 still references
it. POSIX permits that operation; Windows raises PermissionError. Defer only
those locked-file deletions until pytest has restored the original descriptor.
"""

import os


_real_unlink = os.unlink
_deferred_unlinks = []


def _unlink_or_defer(path, *args, **kwargs):
    try:
        return _real_unlink(path, *args, **kwargs)
    except PermissionError:
        _deferred_unlinks.append((path, args, kwargs))
        return None


if os.name == "nt":
    os.unlink = _unlink_or_defer


def pytest_sessionfinish(session, exitstatus):
    if os.name != "nt":
        return
    os.unlink = _real_unlink
    for path, args, kwargs in _deferred_unlinks:
        try:
            _real_unlink(path, *args, **kwargs)
        except (FileNotFoundError, PermissionError):
            pass
