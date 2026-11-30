"""Small, bounded concrete-condition helper; never a PoV validity gate."""
from __future__ import annotations

import re
from pathlib import Path

from crs.src.schemas import validate_record

_CONDITION = re.compile(r"(?P<name>[A-Za-z_][A-Za-z_0-9]*)\s*(?P<op><=|>=|==|!=|<|>)\s*(?P<value>0x[0-9a-fA-F]+|\d+)")
_NUMBER = re.compile(r"(?<![A-Za-z_0-9])(?:0x[0-9a-fA-F]+|\d+)(?![A-Za-z_0-9])")


class BranchSolver:
    def __init__(self, max_values: int = 32, timeout_ms: int = 1000):
        self.max_values = max(1, min(max_values, 128))
        self.timeout_ms = max(1, min(timeout_ms, 5000))

    def propose_boundary_values(self, condition: str) -> list[int]:
        """Return nearby nonnegative values for a concrete integer comparison."""
        match = _CONDITION.search(condition[:512])
        if not match:
            return []
        bound = int(match.group("value"), 16 if match.group("value").startswith("0x") else 10)
        return sorted({value for value in (bound - 1, bound, bound + 1)
                       if 0 <= value <= 2**64 - 1})[:self.max_values]

    def solve_length_constraints(self, condition: str) -> dict:
        """Use a time-limited Z3 check when installed; otherwise retain direct bounds."""
        values = self.propose_boundary_values(condition)
        solver = "direct"
        match = _CONDITION.search(condition[:512])
        if match:
            try:
                import z3
                variable = z3.Int(match.group("name"))
                bound = int(match.group("value"), 16 if match.group("value").startswith("0x") else 10)
                expression = {
                    "<": variable < bound, "<=": variable <= bound,
                    ">": variable > bound, ">=": variable >= bound,
                    "==": variable == bound, "!=": variable != bound,
                }[match.group("op")]
                engine = z3.Solver()
                engine.set(timeout=self.timeout_ms)
                engine.add(variable >= 0, variable <= 2**32 - 1, expression)
                if engine.check() == z3.sat:
                    values = sorted(set(values + [engine.model()[variable].as_long()]))[:self.max_values]
                    solver = "z3"
            except (ImportError, ValueError, AttributeError):
                pass
        return validate_record("SymbolicResult", {
            "condition": condition[:512], "values": values,
            "solver": solver, "evidence": [],
        })

    def cmplog_operands(self, path: Path | None) -> list[int]:
        if path is None or path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
            return []
        values = []
        for token in _NUMBER.findall(path.read_text(errors="replace"))[:64]:
            value = int(token, 16 if token.startswith("0x") else 10)
            values.extend(item for item in (value - 1, value, value + 1)
                          if 0 <= item <= 2**64 - 1)
        return sorted(set(values))[:self.max_values]

    def propose_mutations(self, reach_record: dict, cmplog: Path | None = None) -> dict:
        conditions = [str(value) for value in reach_record.get("unsatisfied_conditions", [])[:8]]
        values = set(self.cmplog_operands(cmplog))
        used = []
        for condition in conditions:
            result = self.solve_length_constraints(condition)
            if result["values"]:
                used.append(result)
                values.update(result["values"])
        return {"values": sorted(values)[:self.max_values], "conditions": used}
