"""Pinned application signatures over TLS, with a narrow loopback-only development exception."""

import http.client
import ipaddress
import json
import ssl
from urllib.parse import urlsplit

from .tls import client_context, transport_context
from .wire import Refusal, canonical, require


class Declined(Refusal):
    """Explicit negative HTTP response, separate from a local policy or signature failure."""


class Disconnected(OSError):
    pass


def origin(value):
    require(type(value) is str and value.isascii() and value.isprintable() and "\\" not in value and " " not in value)
    parts = urlsplit(value)
    require(parts.scheme in ("https", "http") and parts.hostname and parts.path in ("", "/")
            and not parts.fragment and not parts.query and parts.username is None and parts.password is None
            and (parts.port is None or 0 < parts.port < 65536), "Use the organization HTTPS origin")
    if parts.scheme == "http":
        require(parts.hostname in ("127.0.0.1", "::1"), "Use HTTPS outside numeric loopback development")
    return parts


def _unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "Ambiguous reply", 502)
    return result


def request(server, operation, envelope):
    parts = origin(server)
    require(operation in ("enroll", "exchange"))
    if parts.scheme == "https":
        client = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=6, context=transport_context())
    else:
        require(ipaddress.ip_address(parts.hostname).is_loopback)
        client = http.client.HTTPConnection(parts.hostname, parts.port, timeout=4)
    try:
        client.request("POST", "/api/network/v1/" + operation, body=canonical(envelope),
                       headers={"Content-Type": "application/json", "Accept-Encoding": "identity"})
        response = client.getresponse()
        if response.status != 200:
            if response.status in (408, 429, 502, 503, 504):
                raise Disconnected("Service busy or temporarily unavailable")
            raise Declined(response.status, {401: "Device credential or invitation rejected",
                  403: "Reporting is paused or access changed", 409: "Request expired or server state changed"
                  }.get(response.status, "The registry refused this request"))
        raw = response.read(131073)
        require(0 < len(raw) <= 131072 and response.getheader("Content-Type", "").startswith("application/json"),
                "Unexpected registry reply", 502)
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except ssl.SSLError:
        raise Refusal(502, "The organization TLS connection could not be verified") from None
    except (http.client.HTTPException, OSError):
        raise Disconnected("Registry unreachable") from None
    finally:
        client.close()
