"""Comparar versiones de paquetes igual que lo hace cada gestor.

Sin esto, «¿tengo ya la versión arreglada?» da resultados falsos: 1.10 > 1.9, 2.0~rc1 < 2.0
en Debian, y en pacman un sufijo alfabético va antes que nada.

- `alpm_compare`: traducción de alpm_pkg_vercmp/rpmvercmp (pacman, `vercmp`).
- `dpkg_compare`: traducción de verrevcmp de dpkg (`dpkg --compare-versions`).
Devuelven <0, 0 o >0.
"""

from __future__ import annotations


# --- pacman (libalpm) ------------------------------------------------------------------

def _rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    one = two = 0          # posición actual en a y en b
    p1 = p2 = 0            # fin del segmento anterior (para medir separadores)
    la, lb = len(a), len(b)
    while one < la and two < lb:
        while one < la and not a[one].isalnum():
            one += 1
        while two < lb and not b[two].isalnum():
            two += 1
        if one >= la or two >= lb:
            break
        if (one - p1) != (two - p2):  # separadores de distinta longitud
            return -1 if (one - p1) < (two - p2) else 1
        p1, p2 = one, two
        if a[p1].isdigit():
            while p1 < la and a[p1].isdigit():
                p1 += 1
            while p2 < lb and b[p2].isdigit():
                p2 += 1
            isnum = True
        else:
            while p1 < la and a[p1].isalpha():
                p1 += 1
            while p2 < lb and b[p2].isalpha():
                p2 += 1
            isnum = False
        if two == p2:  # el segmento de b es de otro tipo (o vacío)
            return 1 if isnum else -1
        s1, s2 = a[one:p1], b[two:p2]
        if isnum:
            s1, s2 = s1.lstrip("0"), s2.lstrip("0")
            if len(s1) != len(s2):
                return 1 if len(s1) > len(s2) else -1
        if s1 != s2:
            return -1 if s1 < s2 else 1
        one, two = p1, p2
    rest1, rest2 = a[one:], b[two:]
    if not rest1 and not rest2:
        return 0
    # Un resto alfabético nunca gana a un resto vacío (1.0alpha < 1.0).
    if (not rest1 and not rest2[:1].isalpha()) or rest1[:1].isalpha():
        return -1
    return 1


def _alpm_evr(v: str) -> tuple[str, str, str | None]:
    i = 0
    while i < len(v) and v[i].isdigit():
        i += 1
    if i < len(v) and v[i] == ":":
        epoch, rest = v[:i] or "0", v[i + 1:]
    else:
        epoch, rest = "0", v
    if "-" in rest:
        version, release = rest.rsplit("-", 1)
        return epoch, version, release
    return epoch, rest, None


def alpm_compare(a: str, b: str) -> int:
    if a == b:
        return 0
    e1, v1, r1 = _alpm_evr(a)
    e2, v2, r2 = _alpm_evr(b)
    ret = _rpmvercmp(e1, e2)
    if ret == 0:
        ret = _rpmvercmp(v1, v2)
        if ret == 0 and r1 is not None and r2 is not None:
            ret = _rpmvercmp(r1, r2)
    return ret


# --- dpkg ------------------------------------------------------------------------------

def _order(c: str) -> int:
    if c == "~":
        return -1
    if not c or c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _order(a[i]) if i < la else 0
            bc = _order(b[j]) if j < lb else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg_parts(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        upstream, revision = v.rsplit("-", 1)
    else:
        upstream, revision = v, ""
    return epoch, upstream, revision


def dpkg_compare(a: str, b: str) -> int:
    e1, u1, r1 = _dpkg_parts(a)
    e2, u2, r2 = _dpkg_parts(b)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    return _verrevcmp(u1, u2) or _verrevcmp(r1, r2)
