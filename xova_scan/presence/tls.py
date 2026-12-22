"""Verified outbound TLS, including macOS Python builds shipped without a default CA path."""

import os
import ssl
import stat
import sys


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


def client_context():
    return ssl.create_default_context(cafile=macos_ca_bundle())
