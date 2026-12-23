"""Pinned conversion constants for peer energy and distance receipts."""
from types import MappingProxyType

from .canonical import canonical_bytes, sha256_bytes

VERSION = "gp-units/v1"
HARTREE_TO_KCAL = 627.5094740631
HARTREE_TO_EV = 27.211386245988
BOHR_TO_ANGSTROM = 0.529177210903
_FACTORS = MappingProxyType({
    ("hartree", "kcal/mol"): HARTREE_TO_KCAL,
    ("hartree", "eV"): HARTREE_TO_EV,
    ("bohr", "angstrom"): BOHR_TO_ANGSTROM,
})
UNITS_SHA256 = sha256_bytes(canonical_bytes({
    "version": VERSION, "factors": [[*pair, factor] for pair, factor in sorted(_FACTORS.items())],
}))


def convert(value: int | float, source: str, target: str) -> float:
    try:
        factor = _FACTORS[source, target]
    except KeyError as error:
        raise ValueError("unsupported unit conversion") from error
    return value * factor
