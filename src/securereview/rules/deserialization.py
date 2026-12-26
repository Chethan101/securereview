from __future__ import annotations

import ast

from ..models import Confidence, RuleInfo, Severity
from .base import Context, Rule, argument, describe, is_literal

UNSAFE_LOADERS = {
    f"{module}.{function}"
    for module in ("pickle", "cPickle", "_pickle", "dill", "cloudpickle", "marshal")
    for function in ("load", "loads", "Unpickler")
} | {"jsonpickle.decode", "joblib.load", "pandas.read_pickle", "shelve.open", "yaml.unsafe_load",
     "yaml.unsafe_load_all"}  # fmt: skip
SAFE_YAML_LOADERS = {
    f"yaml.{prefix}{name}"
    for prefix in ("", "loader.", "cyaml.")
    for name in ("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader")
}
UNSAFE_YAML_LOADERS = {
    f"yaml.{prefix}{name}"
    for prefix in ("", "loader.", "cyaml.")
    for name in ("Loader", "CLoader", "UnsafeLoader", "CUnsafeLoader", "FullLoader", "CFullLoader")
}


class UnsafeDeserialization(Rule):
    info = RuleInfo(
        id="SR005",
        title="Unsafe deserialization",
        owasp="A08:2025 Software or Data Integrity Failures",
        cwe="CWE-502",
        recommendation=(
            "Use a format that only holds data, such as JSON or yaml.safe_load(). If you have to "
            "use pickle, load only files your own system wrote and check an HMAC signature first."
        ),
        example_fix="data = json.loads(payload)",
    )

    def check(self, node: ast.Call, ctx: Context) -> None:
        name = ctx.full_name(node.func)
        if name is None:
            return
        source = argument(node, 0, "stream", "data", "file", "filename", "f")
        if name in UNSAFE_LOADERS:
            confidence = Confidence.MEDIUM
        elif name in {"yaml.load", "yaml.load_all"}:
            loader = argument(node, 1, "Loader")
            loader_name = ctx.full_name(loader) if loader is not None else None
            if loader_name in SAFE_YAML_LOADERS:
                return
            known_unsafe = loader is None or loader_name in UNSAFE_YAML_LOADERS
            # A custom loader is often a subclass of SafeLoader.
            confidence = Confidence.MEDIUM if known_unsafe else Confidence.LOW
        elif name == "torch.load" and is_literal(argument(node, None, "weights_only"), False):
            confidence = Confidence.MEDIUM
        else:
            return

        value = ctx.value(source)
        if source is not None and value.is_constant and name.endswith("loads"):
            return  # pickle.loads(b"...") on a fixed value
        if value.tainted:
            confidence = Confidence.HIGH
            message = f"{describe(value.holes)} is loaded with `{name}`. "
        else:
            message = f"`{name}` can run code hidden in the data it loads. "
        ctx.report(
            self,
            node,
            Severity.HIGH,
            confidence,
            message + "An attacker who controls the data can take over this program.",
        )
