"""Utilitários de endereço IP compartilhados pelos parsers.

As funções têm cache: num ataque, o mesmo IP aparece milhares de vezes, e o
módulo ``ipaddress`` é puro Python (lento). O cache é limitado, então um log
com milhões de IPs distintos não faz a memória crescer sem controle.
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache

_CACHE_SIZE = 4096


@lru_cache(maxsize=_CACHE_SIZE)
def normalize_ip(text: str) -> str | None:
    """Forma canônica do IP, ou ``None`` se não for um IP válido.

    ``2001:0db8:0:0::1`` vira ``2001:db8::1``, e ``::ffff:203.0.113.5``
    (IPv4 mapeado em IPv6) vira ``203.0.113.5``. Sem isso, o mesmo atacante
    poderia aparecer como dois IPs diferentes e ficar abaixo do limite.
    """
    try:
        addr = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


@lru_cache(maxsize=_CACHE_SIZE)
def is_local_ip(text: str) -> bool:
    """``True`` para loopback (``127.0.0.0/8``, ``::1``) e endereço não especificado.

    Recebe um IP já normalizado por :func:`normalize_ip`.
    """
    addr = ipaddress.ip_address(text)
    return addr.is_loopback or addr.is_unspecified
