"""Temporary macOS supplemental DNS for the isolated VM trial.

The caller must exclusively own both UDP and TCP on the same loopback port
before registering, and close the registration before releasing the sockets.
Registration alone is not proof that the system resolver selected this service.
"""
import ctypes
import plistlib
import sys
import uuid
import weakref
from contextlib import ExitStack


DOMAINS = ("claude.ai", "claude.com", "anthropic.com", "claude.usercontent.com")


def _settings(names, port):
    if type(names) is not tuple or any(type(n) is not str for n in names) or names != DOMAINS:
        raise ValueError("unexpected supplemental DNS scope")
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError("expected an unprivileged loopback port")
    return {
        "ServerAddresses": ["127.0.0.1"],
        "ServerPort": port,
        "SupplementalMatchDomains": list(DOMAINS),
        "SupplementalMatchDomainsNoSearch": 1,
        "SupplementalMatchOrders": [1] * len(DOMAINS),
    }


def _frameworks():
    if sys.platform != "darwin":
        raise OSError("supplemental DNS requires macOS")
    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    sc = ctypes.CDLL("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration")
    ref = ctypes.c_void_p
    cf.CFRelease.argtypes = [ref]
    cf.CFRelease.restype = None
    cf.CFStringCreateWithCString.argtypes = [ref, ctypes.c_char_p, ctypes.c_uint32]
    cf.CFStringCreateWithCString.restype = ref
    cf.CFDataCreate.argtypes = [ref, ctypes.c_char_p, ctypes.c_long]
    cf.CFDataCreate.restype = ref
    cf.CFPropertyListCreateWithData.argtypes = [ref, ref, ctypes.c_ulong, ref, ref]
    cf.CFPropertyListCreateWithData.restype = ref
    sc.SCDynamicStoreCreate.argtypes = [ref, ref, ref, ref]
    sc.SCDynamicStoreCreate.restype = ref
    sc.SCDynamicStoreAddTemporaryValue.argtypes = [ref, ref, ref]
    sc.SCDynamicStoreAddTemporaryValue.restype = ctypes.c_ubyte
    return cf, sc


class _Registration:
    def __init__(self, release, session):
        # The temporary entry is session-owned. Never remove a key explicitly:
        # it might already have been replaced by another session.
        self._release = weakref.finalize(self, release, session)

    def close(self):
        self._release()


def register(names, port):
    """Add one new, session-scoped DNS key. Never overwrite an existing key."""
    payload = plistlib.dumps(_settings(names, port), fmt=plistlib.FMT_BINARY)
    cf, sc = _frameworks()
    key = ("State:/Network/Service/%s/DNS" % uuid.uuid4()).encode("ascii")
    utf8 = 0x08000100  # kCFStringEncodingUTF8
    with ExitStack() as temporaries:
        def own(ref):
            if not ref:
                raise OSError("cannot allocate supplemental DNS property list")
            temporaries.callback(cf.CFRelease, ref)
            return ref

        label = own(cf.CFStringCreateWithCString(None, b"NetGuard Vendor DNS", utf8))
        path = own(cf.CFStringCreateWithCString(None, key, utf8))
        data = own(cf.CFDataCreate(None, payload, len(payload)))
        settings = own(cf.CFPropertyListCreateWithData(None, data, 0, None, None))
        session = sc.SCDynamicStoreCreate(None, label, None, None)
        if not session:
            raise OSError("cannot create temporary DNS session")
        handle = _Registration(cf.CFRelease, session)
        try:
            if not sc.SCDynamicStoreAddTemporaryValue(session, path, settings):
                raise OSError("cannot add temporary DNS service")
            return handle
        except BaseException:
            handle.close()
            raise
