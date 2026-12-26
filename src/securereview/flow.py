"""Walk a module in execution order, tracking what each variable holds.

The analysis stays inside one function at a time. It knows module and class constants, but
a function's parameters are unknown unless the function is a web route handler.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import replace

from .names import dotted_name, imported_name
from .values import CONSTANT, Value, concat, merge, unknown

Env = dict[str, Value]
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

REQUEST_ATTRIBUTES = {
    "args", "form", "values", "json", "data", "files", "cookies", "headers", "view_args",
    "get_json", "get_data", "GET", "POST", "FILES", "COOKIES", "META", "body",
    "query_params", "path_params", "stream",
}  # fmt: skip
ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "websocket"}
# Calls whose result cannot carry an injection payload.
SAFE_CALLS = {"int", "float", "bool", "len", "hash", "ord", "round", "id", "range"}
# Set by the interpreter, not by whoever uses the program.
TRUSTED_ATTRIBUTES = {"sys.executable", "sys.platform", "sys.prefix", "os.sep", "os.linesep"}
SAFE_ANNOTATIONS = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime"}
# Calls that return their argument more or less unchanged.
PASSTHROUGH_CALLS = {"str", "repr", "bytes", "textwrap.dedent", "urllib.parse.unquote"}
PASSTHROUGH_METHODS = {
    "strip", "lstrip", "rstrip", "lower", "upper", "title", "capitalize", "casefold",
    "encode", "decode", "replace", "copy", "split", "splitlines", "removeprefix",
    "removesuffix",
}  # fmt: skip
COLLECTION_CALLS = {
    "list", "tuple", "set", "frozenset", "dict", "sorted", "reversed", "enumerate", "zip",
}  # fmt: skip
# Methods that put their arguments into the object they are called on.
MUTATING_METHODS = {"append", "appendleft", "add", "extend", "insert", "update", "setdefault"}


def label(node: ast.AST) -> str:
    """A piece of code, short enough for a message."""
    return inline(ast.unparse(node))


def inline(text: str, limit: int = 60) -> str:
    """Scanned text as one line. Messages put it between backticks, so it must not have any."""
    text = " ".join(text.split()).replace("`", "'")
    return text if len(text) <= limit else text[: limit - 3] + "..."


class FlowAnalyzer:
    """Visits every node once per path and calls `on_node(node, flow)` for each.

    While `on_node` runs, `flow.value(expr)` answers what an expression holds at that point.
    """

    def __init__(self, imports: dict[str, str], on_node: Callable[[ast.AST, FlowAnalyzer], None]):
        self.imports = imports
        self.on_node = on_node
        self.env: Env = {}
        self.functions: list[FunctionNode] = []  # enclosing functions, outermost first
        self._loop_depth = 0
        self._deferred: list[dict[int, tuple[FunctionNode, Env]]] = []
        self._uses_fastapi = any(p.split(".")[0] == "fastapi" for p in imports.values())

    # ---------------------------------------------------------------- entry points

    def run(self, tree: ast.Module) -> None:
        self._global_names = {
            name for node in ast.walk(tree) if isinstance(node, ast.Global) for name in node.names
        }
        self._run_scope(tree.body)

    def value(self, node: ast.AST | None) -> Value:
        """What is known about an expression, given the variables set so far."""
        if node is None:
            return CONSTANT
        method = getattr(self, f"_value_{type(node).__name__}", None)
        return method(node) if method else unknown(label(node))

    def full_name(self, node: ast.AST) -> str | None:
        """The imported path of a function or class, such as `subprocess.run`."""
        return imported_name(node, self.imports)

    # ---------------------------------------------------------------- scopes

    def _run_scope(self, body: list[ast.stmt]) -> None:
        """Run a block, then the functions defined in it, which see its final variables."""
        self._deferred.append({})
        self._block(body)
        outer = self.env
        for function, class_env in self._deferred.pop().values():
            inherited = {k: v for k, v in outer.items() if k not in self._global_names}
            self.env = {**inherited, **class_env}
            self._function(function)
        self.env = outer

    def _function(self, node: FunctionNode) -> None:
        safe, tainted = self._route_parameters(node)
        args = node.args
        for arg in (*args.posonlyargs, *args.args, args.vararg, *args.kwonlyargs, args.kwarg):
            if arg is None:
                continue
            if arg.arg in safe:
                self.env[arg.arg] = CONSTANT
            else:
                self.env[arg.arg] = unknown(arg.arg, tainted=tainted)
        self.functions.append(node)
        loop_depth, self._loop_depth = self._loop_depth, 0
        self._run_scope(node.body)
        self._loop_depth = loop_depth
        self.functions.pop()

    def _route_parameters(self, node: FunctionNode) -> tuple[set[str], bool]:
        """Parameters the web framework guarantees are numeric, and whether the rest is input."""
        safe: set[str] = set()
        is_route = False
        for decorator in node.decorator_list:
            if not (
                isinstance(decorator, ast.Call)
                and isinstance(decorator.func, ast.Attribute)
                and decorator.func.attr in ROUTE_DECORATORS
                and decorator.args
                and isinstance(decorator.args[0], ast.Constant)
                and isinstance(decorator.args[0].value, str)
            ):
                continue
            is_route = True
            safe.update(re.findall(r"<(?:int|float|uuid):(\w+)>", decorator.args[0].value))
        if is_route and self._uses_fastapi:
            # FastAPI validates annotations. Flask and plain Python do not.
            safe.update(
                arg.arg
                for arg in (*node.args.args, *node.args.kwonlyargs)
                if arg.annotation is not None and dotted_name(arg.annotation) in SAFE_ANNOTATIONS
            )
        return safe, is_route

    def _class(self, node: ast.ClassDef) -> None:
        for expression in (*node.decorator_list, *node.bases, *node.keywords):
            self._visit(expression)
        outer = self.env
        self.env = dict(outer)
        self._deferred.append({})
        self._block(node.body)
        class_vars = {k: v for k, v in self.env.items() if outer.get(k) is not v}
        self.env = outer
        methods = self._deferred.pop()
        # `self.TABLE` is a constant only if no method assigns to it.
        reassigned = {
            child.attr
            for child in ast.walk(node)
            if isinstance(child, ast.Attribute) and isinstance(child.ctx, ast.Store)
        }
        class_env = {
            f"{prefix}.{name}": value
            for name, value in class_vars.items()
            if name not in reassigned
            for prefix in ("self", "cls", node.name)
        }
        for key, (function, inner_env) in methods.items():
            self._deferred[-1][key] = (function, {**class_env, **inner_env})

    # ---------------------------------------------------------------- statements

    def _block(self, body: list[ast.stmt]) -> bool:
        """Run statements in order. Returns True if the end of the block is unreachable."""
        terminated = False
        for statement in body:
            terminated = self._statement(statement) or terminated
        return terminated

    def _statement(self, node: ast.stmt) -> bool:
        if isinstance(node, FunctionNode):
            self.on_node(node, self)
            defaults = [d for d in (*node.args.defaults, *node.args.kw_defaults) if d]
            for expression in (*node.decorator_list, *defaults):
                self._visit(expression)
            self.env.pop(node.name, None)
            self._deferred[-1][id(node)] = (node, {})
            return False
        if isinstance(node, ast.ClassDef):
            self._class(node)
            return False
        if isinstance(node, ast.If):
            return self._if(node)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            self._loop(node)
            return False
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                self._visit(item.context_expr)
                if item.optional_vars is not None:
                    self._bind(item.optional_vars, unknown(label(item.context_expr)))
            return self._block(node.body)
        if isinstance(node, (ast.Try, ast.TryStar)):
            return self._try(node)
        if isinstance(node, ast.Match):
            self._match(node)
            return False

        self._visit(node)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self._assign(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            self._assign(node.target, node.value)
        elif isinstance(node, ast.AugAssign):
            self._augment(node)
        return isinstance(node, (ast.Return, ast.Raise, ast.Continue, ast.Break))

    def _if(self, node: ast.If) -> bool:
        self._visit(node.test)
        before = self.env
        allowed_if_true, allowed_if_false = self._allow_listed(node.test)
        for name in (*allowed_if_true, *allowed_if_false):
            # Checked in one branch only, so it has to stay unknown in the other.
            before.setdefault(name, unknown(name))

        self.env = {**before, **dict.fromkeys(allowed_if_true, CONSTANT)}
        body_ends = self._block(node.body)
        after_body = self.env

        self.env = {**before, **dict.fromkeys(allowed_if_false, CONSTANT)}
        else_ends = self._block(node.orelse)
        after_else = self.env

        if body_ends and not else_ends:
            self.env = after_else
        elif else_ends and not body_ends:
            self.env = after_body
        else:
            self.env = self._merge_envs(after_body, after_else)
        return body_ends and else_ends

    def _allow_listed(self, test: ast.expr) -> tuple[list[str], list[str]]:
        """Names proven to be one of a fixed set of values if `test` is true, or if false."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            if_true, if_false = self._allow_listed(test.operand)
            return if_false, if_true
        if isinstance(test, ast.BoolOp):
            results = [self._allow_listed(value) for value in test.values]
            if isinstance(test.op, ast.And):
                return [name for if_true, _ in results for name in if_true], []
            return [], [name for _, if_false in results for name in if_false]
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            name = dotted_name(test.left)
            allowed = self.value(test.comparators[0])
            if name and allowed.is_constant and allowed.collection:
                if isinstance(test.ops[0], ast.In):
                    return [name], []
                if isinstance(test.ops[0], ast.NotIn):
                    return [], [name]
        return [], []

    def _loop(self, node: ast.For | ast.AsyncFor | ast.While) -> None:
        is_while = isinstance(node, ast.While)
        self._visit(node.test if is_while else node.iter)
        before = dict(self.env)
        # A second pass sees strings that grow across iterations. Only the outermost loop
        # repeats, so deep nesting does not multiply the work.
        passes = 2 if self._loop_depth == 0 else 1
        self._loop_depth += 1
        for _ in range(passes):
            if not is_while:
                self._bind(node.target, self._element(node.iter))
            self._block(node.body)
            self.env = self._merge_envs(before, self.env)
        self._loop_depth -= 1
        self._block(node.orelse)

    def _try(self, node: ast.Try | ast.TryStar) -> bool:
        before = dict(self.env)
        body_ends = self._block(node.body)
        in_handler = self._merge_envs(before, self.env)
        body_ends = self._block(node.orelse) or body_ends
        reachable = [] if body_ends else [self.env]
        for handler in node.handlers:
            self.env = dict(in_handler)
            if handler.type is not None:
                self._visit(handler.type)
            if not self._block(handler.body):
                reachable.append(self.env)
        self.env = reachable[0] if reachable else in_handler
        for env in reachable[1:]:
            self.env = self._merge_envs(self.env, env)
        return self._block(node.finalbody) or not reachable

    def _match(self, node: ast.Match) -> None:
        self._visit(node.subject)
        before = self.env
        result = dict(before)
        for case in node.cases:
            self.env = dict(before)
            for child in ast.walk(case.pattern):
                name = getattr(child, "name", None) or getattr(child, "rest", None)
                if name:
                    self.env[name] = self._derived(self.value(node.subject), name)
            if case.guard is not None:
                self._visit(case.guard)
            if not self._block(case.body):
                result = self._merge_envs(result, self.env)
        self.env = result

    @staticmethod
    def _merge_envs(a: Env, b: Env) -> Env:
        result = {**a, **b}
        for name in a.keys() & b.keys():
            result[name] = merge(a[name], b[name])
        return result

    # ---------------------------------------------------------------- assignment

    def _assign(self, target: ast.expr, value: ast.expr) -> None:
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and isinstance(value, (ast.Tuple, ast.List))
            and len(target.elts) == len(value.elts)
            and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
        ):
            pairs = [(t, self.value(v)) for t, v in zip(target.elts, value.elts, strict=True)]
            for element, element_value in pairs:
                self._bind(element, element_value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            self._bind(target, self._element(value))
        else:
            self._bind(target, self.value(value))

    def _bind(self, target: ast.expr, value: Value) -> None:
        if isinstance(target, ast.Starred):
            self._bind(target.value, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._bind(element, value)
        elif isinstance(target, ast.Subscript):
            # `d[key] = x`: the container now also holds x.
            name = dotted_name(target.value)
            if name in self.env:
                merged = merge(self.env[name], value)
                self.env[name] = replace(merged, collection=self.env[name].collection)
        elif name := dotted_name(target):
            self.env[name] = value.renamed(name)

    def _augment(self, node: ast.AugAssign) -> None:
        name = dotted_name(node.target)
        if name is None:
            return
        combined = ast.BinOp(left=node.target, op=node.op, right=node.value)
        self.env[name] = self.value(ast.copy_location(combined, node))

    # ---------------------------------------------------------------- expressions

    def _visit(self, node: ast.AST) -> None:
        """Report a node and everything inside it to the rules."""
        self.on_node(node, self)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            outer = self.env
            self.env = dict(outer)
            for generator in node.generators:
                self._visit(generator.iter)
                self._bind(generator.target, self._element(generator.iter))
                for condition in generator.ifs:
                    self._visit(condition)
            elements = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
            for element in elements:
                self._visit(element)
            self.env = outer
            return
        if isinstance(node, ast.Lambda):
            outer = self.env
            names = [arg.arg for arg in (*node.args.args, *node.args.kwonlyargs)]
            self.env = {**outer, **{name: unknown(name) for name in names}}
            self._visit(node.body)
            self.env = outer
            return
        for child in ast.iter_child_nodes(node):
            if not isinstance(child, (ast.expr_context, ast.operator)):
                self._visit(child)
        if isinstance(node, ast.NamedExpr):
            self._bind(node.target, self.value(node.value))
        elif isinstance(node, ast.Call):
            self._mutate(node)

    def _mutate(self, node: ast.Call) -> None:
        """`parts.append(x)`: the list now also holds x."""
        if not (isinstance(node.func, ast.Attribute) and node.func.attr in MUTATING_METHODS):
            return
        name = dotted_name(node.func.value)
        if name not in self.env:
            return
        for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
            container = self.env[name]
            merged = merge(container, self.value(argument))
            self.env[name] = replace(merged, collection=container.collection)

    @staticmethod
    def _derived(base: Value, name: str) -> Value:
        """Something taken out of `base`, such as an attribute, an item or a method result."""
        if base.is_constant:
            return CONSTANT
        hole = next((hole for hole in base.holes if hole.tainted), None)
        if hole is None:
            return unknown(name)
        return Value(holes=(replace(hole, label=name, shell_quoted=False),))

    def _element(self, node: ast.expr) -> Value:
        """One item of an iterable."""
        return self._derived(self.value(node), label(node))

    def _value_Constant(self, node: ast.Constant) -> Value:
        value = node.value
        if isinstance(value, bytes):
            value = value.decode("latin-1")
        return Value(text=str(value), line=node.lineno) if value is not None else CONSTANT

    def _value_Name(self, node: ast.Name) -> Value:
        return self.env.get(node.id) or unknown(node.id)

    def _value_Attribute(self, node: ast.Attribute) -> Value:
        name = dotted_name(node)
        if name and name in self.env:
            return self.env[name]
        if name and self._is_request_input(self.full_name(node) or name):
            return unknown(name, tainted=True)
        full_name = self.full_name(node)
        if full_name == "sys.argv":
            return unknown("sys.argv", tainted=True)
        if full_name in TRUSTED_ATTRIBUTES:
            return CONSTANT
        # An attribute of a constant is still unknown: `Config.table` can be set elsewhere.
        base = self.value(node.value)
        return self._derived(base, label(node)) if base.holes else unknown(label(node))

    def _is_request_input(self, name: str) -> bool:
        *owner, attribute = name.split(".")
        return bool(owner) and owner[-1] == "request" and attribute in REQUEST_ATTRIBUTES

    def _value_Subscript(self, node: ast.Subscript) -> Value:
        name = dotted_name(node.value)
        base = self.value(node.value)
        # Looking up user input in a fixed dict or list gives one of the fixed values.
        if base.is_constant and (name is None or name in self.env):
            return CONSTANT
        return self._derived(base, label(node))

    def _value_JoinedStr(self, node: ast.JoinedStr) -> Value:
        return concat((self.value(part) for part in node.values), node.lineno)

    def _value_FormattedValue(self, node: ast.FormattedValue) -> Value:
        spec = self.value(node.format_spec).text
        # `{x:d}` and `{x:.2f}` raise an error unless x is a number.
        if re.search(r"[bcdeEfFgGoxX%]$", spec):
            return CONSTANT
        return self.value(node.value)

    def _value_BinOp(self, node: ast.BinOp) -> Value:
        left, right = self.value(node.left), self.value(node.right)
        if not isinstance(node.op, ast.Mult) and any(
            isinstance(side, ast.Constant) and isinstance(side.value, (int, float))
            for side in (node.left, node.right)
        ):
            return CONSTANT  # arithmetic such as `page - 1`, which fails on a string
        if isinstance(node.op, ast.Add):
            combined = concat((left, right), node.lineno)
            return replace(combined, collection=left.collection or right.collection)
        if isinstance(node.op, ast.Mod) and (left.text or left.built):
            if re.fullmatch(r"(?:[^%]|%%|%[-+ #0-9.]*[diouxXeEfFgGc])*", left.text):
                return left  # only numeric placeholders
            return concat((left, right), node.lineno)
        if isinstance(node.op, ast.Mult) and left.is_constant:
            return left  # "?, " * n
        if left.is_constant and right.is_constant:
            return CONSTANT
        return unknown(label(node), tainted=left.tainted or right.tainted)

    def _value_IfExp(self, node: ast.IfExp) -> Value:
        return merge(self.value(node.body), self.value(node.orelse))

    def _value_BoolOp(self, node: ast.BoolOp) -> Value:
        result = self.value(node.values[0])
        for operand in node.values[1:]:
            result = merge(result, self.value(operand))
        return result

    def _value_Compare(self, node: ast.Compare) -> Value:
        return CONSTANT  # True or False

    def _value_NamedExpr(self, node: ast.NamedExpr) -> Value:
        return self.value(node.value)

    def _value_Await(self, node: ast.Await) -> Value:
        return self.value(node.value)

    def _value_Starred(self, node: ast.Starred) -> Value:
        return self.value(node.value)

    def _collection(self, elements: list[ast.expr]) -> Value:
        values = [self.value(element) for element in elements]
        combined = concat(
            (piece for value in values for piece in (value, Value(text=" "))),
            getattr(elements[0], "lineno", None) if elements else None,
        )
        return replace(combined, collection=True)

    def _value_List(self, node: ast.List | ast.Tuple | ast.Set) -> Value:
        return self._collection(node.elts)

    _value_Tuple = _value_Set = _value_List

    def _value_Dict(self, node: ast.Dict) -> Value:
        return self._collection(node.values)

    def _value_ListComp(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp) -> Value:
        outer = self.env
        self.env = dict(outer)
        for generator in node.generators:
            self._bind(generator.target, self._element(generator.iter))
            for condition in generator.ifs:
                self.env.update(dict.fromkeys(self._allow_listed(condition)[0], CONSTANT))
        element = self.value(node.elt)
        self.env = outer
        return replace(element, collection=True)

    _value_SetComp = _value_GeneratorExp = _value_ListComp

    def _value_Call(self, node: ast.Call) -> Value:
        name = self.full_name(node.func) or dotted_name(node.func) or ""
        if name in SAFE_CALLS:
            return CONSTANT
        if name == "input":
            return unknown(label(node), tainted=True)
        if name == "shlex.quote":
            return unknown(label(node), shell_quoted=True)
        if name in PASSTHROUGH_CALLS and node.args:
            return self.value(node.args[0])
        if name in COLLECTION_CALLS and not node.keywords:
            value = self.value(node.args[0]) if len(node.args) == 1 else self._collection(node.args)
            return replace(value, collection=True)
        if isinstance(node.func, ast.Attribute):
            return self._method_call(node, node.func)
        return unknown(label(node))

    def _method_call(self, node: ast.Call, func: ast.Attribute) -> Value:
        receiver = self.value(func.value)
        arguments = [self.value(arg) for arg in node.args]
        arguments += [self.value(keyword.value) for keyword in node.keywords]
        is_string = bool(receiver.text or receiver.built)
        if func.attr in {"format", "format_map"} and is_string:
            return concat((receiver, *arguments), node.lineno)
        if func.attr == "join" and len(arguments) == 1 and receiver.is_constant:
            return replace(arguments[0], collection=False, line=node.lineno)
        if func.attr in PASSTHROUGH_METHODS and (is_string or receiver.tainted):
            if func.attr == "replace" and is_string:
                return concat((receiver, *arguments[1:]), node.lineno)
            return receiver
        if receiver.collection and receiver.is_constant:
            if func.attr == "get":
                return arguments[1] if len(arguments) > 1 else CONSTANT
            if func.attr in {"keys", "values", "items"}:
                return receiver
        if receiver.tainted:
            return self._derived(receiver, label(node))
        if self._is_request_input(self.full_name(func) or dotted_name(func) or ""):
            return unknown(label(node), tainted=True)
        return unknown(label(node))
