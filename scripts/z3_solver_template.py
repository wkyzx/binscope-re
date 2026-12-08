#!/usr/bin/env python3
"""Reusable Z3 SMT constraint-solving and MBA equivalence verification harness.

Provides a pitfall-proof BitVec helper context (u8/u16/u32/u64, ASCII range helpers,
unsigned shifts, rotations, S-box lookup), multi-solution enumeration with blocking
clauses, optional concrete verification callback, and a safe AST-based MBA prover.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import inspect
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


def _import_z3() -> Any:
    try:
        import z3  # type: ignore
        return z3
    except ImportError:
        return None


class Z3Context:
    """Safe BitVec helper library preventing signed-shift and unbounded-int pitfalls."""

    def __init__(self, z3_mod: Any) -> None:
        self.z3 = z3_mod
        self.tracked: List[Any] = []

    def track(self, *vars_or_lists: Any) -> List[Any]:
        for item in vars_or_lists:
            if isinstance(item, (list, tuple)):
                self.tracked.extend(item)
            else:
                self.tracked.append(item)
        return self.tracked

    def u8(self, name: str, track: bool = True) -> Any:
        v = self.z3.BitVec(name, 8)
        if track:
            self.tracked.append(v)
        return v

    def u16(self, name: str, track: bool = True) -> Any:
        v = self.z3.BitVec(name, 16)
        if track:
            self.tracked.append(v)
        return v

    def u32(self, name: str, track: bool = True) -> Any:
        v = self.z3.BitVec(name, 32)
        if track:
            self.tracked.append(v)
        return v

    def u64(self, name: str, track: bool = True) -> Any:
        v = self.z3.BitVec(name, 64)
        if track:
            self.tracked.append(v)
        return v

    def byte_array(self, prefix: str, length: int, track: bool = True) -> List[Any]:
        return [self.u8(f"{prefix}_{i}", track=track) for i in range(length)]

    def bv_val(self, value: int, bits: int) -> Any:
        return self.z3.BitVecVal(value & ((1 << bits) - 1), bits)

    def ascii_printable(self, bv: Any) -> Any:
        return self.z3.And(self.z3.UGE(bv, 0x20), self.z3.ULE(bv, 0x7E))

    def ascii_alnum(self, bv: Any) -> Any:
        z = self.z3
        return z.Or(
            z.And(z.UGE(bv, ord("0")), z.ULE(bv, ord("9"))),
            z.And(z.UGE(bv, ord("A")), z.ULE(bv, ord("Z"))),
            z.And(z.UGE(bv, ord("a")), z.ULE(bv, ord("z"))),
        )

    def hex_char(self, bv: Any) -> Any:
        z = self.z3
        return z.Or(
            z.And(z.UGE(bv, ord("0")), z.ULE(bv, ord("9"))),
            z.And(z.UGE(bv, ord("A")), z.ULE(bv, ord("F"))),
            z.And(z.UGE(bv, ord("a")), z.ULE(bv, ord("f"))),
        )

    def lshr(self, x: Any, n: Any) -> Any:
        return self.z3.LShR(x, n)

    def rol(self, x: Any, n: int) -> Any:
        bits = x.size()
        n = n % bits
        if n == 0:
            return x
        return (x << n) | self.z3.LShR(x, bits - n)

    def ror(self, x: Any, n: int) -> Any:
        bits = x.size()
        n = n % bits
        if n == 0:
            return x
        return self.z3.LShR(x, n) | (x << (bits - n))

    def sbox_lookup(
        self,
        table: Sequence[int],
        idx: Any,
        val_bits: int = 8,
        use_array: bool = False,
    ) -> Any:
        """Symbolic lookup into a fixed constant S-box via Z3 Array or balanced If tree."""
        z = self.z3
        idx_bits = idx.size()
        if use_array:
            arr = z.K(z.BitVecSort(idx_bits), z.BitVecVal(0, val_bits))
            for i, val in enumerate(table):
                arr = z.Store(arr, z.BitVecVal(i, idx_bits), z.BitVecVal(val, val_bits))
            return z.Select(arr, idx)

        def build_tree(lo: int, hi: int) -> Any:
            if lo + 1 == hi:
                return z.BitVecVal(table[lo], val_bits)
            mid = (lo + hi) // 2
            return z.If(z.ULT(idx, mid), build_tree(lo, mid), build_tree(mid, hi))

        if not table:
            raise ValueError("S-box table must be non-empty")
        return build_tree(0, len(table))


class SafeBitVecExprParser:
    """Safe AST evaluator converting arithmetic/bitwise strings into Z3 BitVec expressions."""

    def __init__(self, z3_mod: Any, bits: int) -> None:
        self.z3 = z3_mod
        self.bits = bits
        self.vars: Dict[str, Any] = {}

    def parse(self, expr: str) -> Any:
        try:
            tree = ast.parse(expr, mode="eval")
        except SyntaxError as exc:
            raise ValueError(f"Invalid expression syntax: {exc}") from exc
        return self._visit(tree.body)

    def _get_var(self, name: str) -> Any:
        if name not in self.vars:
            self.vars[name] = self.z3.BitVec(name, self.bits)
        return self.vars[name]

    def _visit(self, node: ast.AST) -> Any:
        z = self.z3
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return z.BitVecVal(node.value & ((1 << self.bits) - 1), self.bits)
        if isinstance(node, ast.Name):
            if not node.id.isidentifier() or node.id.startswith("_"):
                raise ValueError(f"Disallowed identifier: {node.id}")
            return self._get_var(node.id)
        if isinstance(node, ast.UnaryOp):
            operand = self._visit(node.operand)
            if isinstance(node.op, ast.Invert):
                return ~operand
            if isinstance(node.op, ast.USub):
                return -operand
            if isinstance(node.op, ast.UAdd):
                return operand
            raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
        if isinstance(node, ast.BinOp):
            left = self._visit(node.left)
            right = self._visit(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.BitAnd):
                return left & right
            if isinstance(node.op, ast.BitOr):
                return left | right
            if isinstance(node.op, ast.BitXor):
                return left ^ right
            if isinstance(node.op, ast.LShift):
                return left << right
            if isinstance(node.op, ast.RShift):
                return z.LShR(left, right)
            raise ValueError(f"Unsupported binary operator: {type(node.op).__name__}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fn = node.func.id
            args = [self._visit(a) for a in node.args]
            if node.keywords:
                raise ValueError("Keyword arguments are not supported in expressions")
            if fn == "lshr" and len(args) == 2:
                return z.LShR(args[0], args[1])
            if fn == "ashr" and len(args) == 2:
                return args[0] >> args[1]
            if fn == "udiv" and len(args) == 2:
                return z.UDiv(args[0], args[1])
            if fn == "urem" and len(args) == 2:
                return z.URem(args[0], args[1])
            if fn == "rol" and len(args) == 2:
                return z.RotateLeft(args[0], args[1])
            if fn == "ror" and len(args) == 2:
                return z.RotateRight(args[0], args[1])
            raise ValueError(f"Unsupported helper call: {fn}")
        raise ValueError(f"Disallowed AST node in expression: {type(node).__name__}")


def prove_mba(expr1: str, expr2: str, bits: int, timeout_ms: int) -> Dict[str, Any]:
    z3 = _import_z3()
    if z3 is None:
        raise RuntimeError("z3-solver is not installed. Install via: pip install z3-solver")
    t0 = time.perf_counter()
    parser = SafeBitVecExprParser(z3, bits)
    e1 = parser.parse(expr1)
    e2 = parser.parse(expr2)
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(e1 != e2)
    res = solver.check()
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    stats = {k: solver.statistics().get_key_value(k) for k in solver.statistics().keys()}

    if res == z3.unsat:
        return {
            "mode": "prove_mba",
            "status": "PROVEN_EQUIVALENT",
            "bits": bits,
            "expr1": expr1,
            "expr2": expr2,
            "elapsed_ms": elapsed_ms,
            "solutions": [],
            "statistics": stats,
        }
    if res == z3.sat:
        model = solver.model()
        ce = {name: hex(model.eval(bv, model_completion=True).as_long()) for name, bv in sorted(parser.vars.items())}
        v1 = hex(model.eval(e1, model_completion=True).as_long())
        v2 = hex(model.eval(e2, model_completion=True).as_long())
        return {
            "mode": "prove_mba",
            "status": "COUNTEREXAMPLE_FOUND",
            "bits": bits,
            "expr1": expr1,
            "expr2": expr2,
            "elapsed_ms": elapsed_ms,
            "solutions": [{"vars": ce, "expr1_val": v1, "expr2_val": v2, "verified": True}],
            "statistics": stats,
        }
    return {
        "mode": "prove_mba",
        "status": "unknown",
        "bits": bits,
        "expr1": expr1,
        "expr2": expr2,
        "elapsed_ms": elapsed_ms,
        "solutions": [],
        "statistics": stats,
    }


def _extract_solution(model: Any, tracked: List[Any], verifier: Optional[Callable[..., bool]]) -> Dict[str, Any]:
    var_map: Dict[str, int] = {}
    raw_bytes = bytearray()
    all_u8 = bool(tracked) and all(v.size() == 8 for v in tracked)
    for v in tracked:
        val = model.eval(v, model_completion=True).as_long()
        var_map[str(v)] = val
        if all_u8:
            raw_bytes.append(val & 0xFF)

    hex_str = raw_bytes.hex() if all_u8 else ""
    ascii_str = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw_bytes) if all_u8 else ""
    verified: Optional[bool] = None
    if verifier is not None:
        sig = inspect.signature(verifier)
        if len(sig.parameters) == 1:
            verified = bool(verifier(bytes(raw_bytes) if all_u8 else var_map))
        else:
            verified = bool(verifier(bytes(raw_bytes), var_map))

    return {
        "hex": hex_str,
        "ascii": ascii_str,
        "vars": {k: f"0x{val:x}" for k, val in var_map.items()},
        "verified": verified,
    }


def run_problem_module(problem_path: Path, timeout_ms: int, max_solutions: int) -> Dict[str, Any]:
    z3 = _import_z3()
    if z3 is None:
        raise RuntimeError("z3-solver is not installed. Install via: pip install z3-solver")

    spec = importlib.util.spec_from_file_location("binscope_z3_problem", str(problem_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load problem module: {problem_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    build_fn = getattr(mod, "build_constraints", None)
    if not callable(build_fn):
        raise RuntimeError("Problem module must define callable build_constraints(solver, ctx)")
    verifier = getattr(mod, "verify_solution", None)
    if verifier is not None and not callable(verifier):
        verifier = None

    t0 = time.perf_counter()
    ctx = Z3Context(z3)
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    returned = build_fn(solver, ctx)
    tracked: List[Any] = list(returned) if isinstance(returned, (list, tuple)) else list(ctx.tracked)

    solutions: List[Dict[str, Any]] = []
    final_status = "unsat"
    for _ in range(max(1, max_solutions)):
        res = solver.check()
        if res == z3.sat:
            final_status = "sat"
            model = solver.model()
            solutions.append(_extract_solution(model, tracked, verifier))
            if not tracked:
                break
            solver.add(z3.Or([v != model.eval(v, model_completion=True) for v in tracked]))
        elif res == z3.unsat:
            if not solutions:
                final_status = "unsat"
            break
        else:
            if not solutions:
                final_status = "unknown"
            break

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    stats = {k: solver.statistics().get_key_value(k) for k in solver.statistics().keys()}
    return {
        "mode": "problem",
        "problem": str(problem_path),
        "status": final_status,
        "elapsed_ms": elapsed_ms,
        "solutions": solutions,
        "statistics": stats,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Reusable Z3 SMT constraint-solving and MBA equivalence prover harness."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--problem",
        help="Path to Python constraint module defining build_constraints(solver, ctx) and optional verify_solution(raw_bytes).",
    )
    mode.add_argument(
        "--prove-mba",
        nargs=2,
        metavar=("EXPR1", "EXPR2"),
        help="Prove BitVec equivalence of two arithmetic/bitwise expressions via safe AST parsing.",
    )
    parser.add_argument("--bits", type=int, default=32, help="BitVec width for --prove-mba (default: 32).")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="Z3 solver timeout in ms (default: 15000).")
    parser.add_argument("--max-solutions", type=int, default=5, help="Max models to enumerate (default: 5).")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output (default).")
    args = parser.parse_args(argv)

    if args.bits not in (8, 16, 32, 64, 128):
        print("error: --bits must be one of 8, 16, 32, 64, 128", file=sys.stderr)
        return 2

    if _import_z3() is None:
        print(
            "error: optional dependency 'z3-solver' is not installed. Run: pip install z3-solver",
            file=sys.stderr,
        )
        return 1

    try:
        if args.prove_mba:
            result = prove_mba(args.prove_mba[0], args.prove_mba[1], args.bits, args.timeout_ms)
        else:
            p = Path(args.problem)
            if not p.is_file():
                print(f"error: problem file not found: {p}", file=sys.stderr)
                return 2
            result = run_problem_module(p, args.timeout_ms, args.max_solutions)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
