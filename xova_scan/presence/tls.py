"""Verified outbound TLS, including macOS Python builds shipped without a default CA path."""

import os
import ssl
import stat
import sys
import threading
import time


def macos_ca_bundle():
    if sys.platform == "darwin":
        defaults = ssl.get_default_verify_paths()
        if (defaults.cafile or defaults.capath or defaults.openssl_cafile_env in os.environ
                or defaults.openssl_capath_env in os.environ):
            return None  # Never broaden explicit trust or override a custom CA configuration.
        bundle = "/etc/ssl/cert.pem"
        try:
            info = os.lstat(bundle)
        except OSError:
            return None
        if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022:
            return bundle
    return None


def _only_file():
    """Only file-based trust can be reused with a complete change detector."""
    defaults = ssl.get_default_verify_paths()
    if defaults.openssl_capath_env in os.environ or "SSLKEYLOGFILE" in os.environ:
        return None
    if defaults.openssl_cafile_env in os.environ:
        return os.environ[defaults.openssl_cafile_env] or None
    if defaults.capath or os.name == "nt":
        return None
    return defaults.cafile or macos_ca_bundle()


def client_context():
    # Explicit file-only deployments must not silently add OpenSSL's default CA directory.
    return ssl.create_default_context(cafile=_only_file())


_guard = threading.Lock()
_cached = None


def _identity(path):
    metadata = os.stat(path)
    if stat.S_ISREG(metadata.st_mode):
        return (path, metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)
    return None


def transport_context():
    """A verified TLS handshake per connection. Reuse only unchanged CA parsing, for up to 30 seconds."""
    global _cached
    path = _only_file()
    if not path:
        return client_context()
    with _guard:
        stamp = _identity(path)
        if stamp is None:
            return client_context()
        if _cached and _cached[0] == stamp and time.monotonic() < _cached[1]:
            return _cached[2]
        _cached = None
        context = ssl.create_default_context(cafile=path)
        if _identity(path) != stamp or path != _only_file():
            raise ssl.SSLError("Trust configuration changed during loading")
        _cached = stamp, time.monotonic() + 30, context
        return context
