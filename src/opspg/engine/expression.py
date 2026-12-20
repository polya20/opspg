from __future__ import annotations
import ast
import operator
from typing import Any, Dict

_OPS = {
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
}


def evaluate_condition(expr: str | None, telemetry: Dict[str, Any]) -> bool:
    """Safe AST evaluator for deterministic edge conditions (no eval())."""
    if not expr:
        return False
    tree = ast.parse(expr, mode="eval")
    return bool(_eval_node(tree.body, telemetry))


def _eval_node(node: ast.AST, telemetry: Dict[str, Any]) -> Any:
    if isinstance(node, ast.BoolOp):
        vals = [_eval_node(v, telemetry) for v in node.values]
        if isinstance(node.op, ast.And):
            return all(vals)
        if isinstance(node.op, ast.Or):
            return any(vals)
        raise ValueError("Unsupported boolean operator")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return not _eval_node(node.operand, telemetry)
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, telemetry)
        for op, comparator in zip(node.ops, node.comparators):
            right = _eval_node(comparator, telemetry)
            if left is None or right is None:
                return False
            op_fn = _OPS.get(type(op))
            if op_fn is None:
                raise ValueError(f"Unsupported comparison: {type(op)}")
            if not op_fn(left, right):
                return False
            left = right
        return True
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "telemetry":
        return telemetry.get(node.attr)
    if isinstance(node, ast.Constant):
        return node.value
    raise ValueError(f"Disallowed AST expression node: {type(node)}")
