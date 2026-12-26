from .base import Context, Rule
from .command_injection import CommandInjection
from .deserialization import UnsafeDeserialization
from .secrets import HardcodedSecret
from .sql_injection import SqlInjection
from .weak_crypto import WeakCrypto

ALL_RULES: tuple[type[Rule], ...] = (
    SqlInjection,
    CommandInjection,
    HardcodedSecret,
    WeakCrypto,
    UnsafeDeserialization,
)

__all__ = ["ALL_RULES", "Context", "Rule"]
