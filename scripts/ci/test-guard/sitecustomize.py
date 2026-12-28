"""CI-only network guard; not part of the product.

Loaded automatically when this directory is on PYTHONPATH.  Refuses any socket connect to a
non-loopback address, as if nothing listened there, so a test can never reach the network.
127.0.0.0/8 and ::1 are loopback; Unix sockets are not affected.
"""
import ipaddress
import socket

_connect, _connect_ex = socket.socket.connect, socket.socket.connect_ex


def _is_loopback(host) -> bool:
    if not isinstance(host, str):
        return False
    if host == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def _refused(sock, address) -> bool:
    if sock.family in (socket.AF_INET, socket.AF_INET6) and isinstance(address, tuple) and address:
        return not _is_loopback(address[0])
    return False


def connect(self, address):
    if _refused(self, address):
        raise ConnectionRefusedError(111, "guarded: CI tests may connect to loopback addresses only")
    return _connect(self, address)


def connect_ex(self, address):
    return 111 if _refused(self, address) else _connect_ex(self, address)


socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
