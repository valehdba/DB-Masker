"""Columns linked by foreign keys must be masked identically, with the constraints out of the way."""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from dbmasker.masking.methods import METHODS
from dbmasker.models import Column, ForeignKeyRef, MaskPlan, MaskRule, Table

Node = tuple[str, str, str]  # schema, table, column

#: Distinct inputs stay distinct, so references and parent keys survive.
LINKABLE = tuple(m.id for m in METHODS.values() if m.unique_safe)


@dataclass
class Relations:
    plan: MaskPlan  # the user's plan plus the linked columns
    linked: set[Node] = field(default_factory=set)
    shapes: dict[Node, Column] = field(default_factory=dict)  # common size limits per group
    constraints: list[ForeignKeyRef] = field(default_factory=list)  # to suspend
    errors: list[tuple[str, str]] = field(default_factory=list)  # table, message
    warnings: list[tuple[str, str]] = field(default_factory=list)


def _groups(foreign_keys: list[ForeignKeyRef]) -> dict[Node, set[Node]]:
    """Connected components of columns joined by foreign keys."""
    group_of: dict[Node, set[Node]] = {}
    for fk in foreign_keys:
        for column, ref_column in zip(fk.columns, fk.ref_columns, strict=True):
            child, parent = (fk.schema, fk.table, column), (fk.ref_schema, fk.ref_table, ref_column)
            merged = group_of.get(child, {child}) | group_of.get(parent, {parent})
            for node in merged:
                group_of[node] = merged
    return group_of


def _narrowest(columns: list[Column]) -> Column:
    lengths = [c.max_length for c in columns if c.max_length is not None]
    limits = [c.int_max for c in columns if c.int_max is not None]
    return replace(
        columns[0],
        max_length=min(lengths, default=None),
        byte_length=any(c.byte_length for c in columns),
        int_max=min(limits, default=None),
    )


def expand(plan: MaskPlan, tables: list[Table], foreign_keys: list[ForeignKeyRef]) -> Relations:
    by_name = {(t.schema, t.name): t for t in tables}
    rules = {(t.schema, t.table, r.column): r for t in plan.tables for r in t.rules}
    result = Relations(MaskPlan.from_dict(plan.to_dict()))
    group_of = _groups(foreign_keys)
    parents = {(fk.ref_schema, fk.ref_table, c) for fk in foreign_keys for c in fk.ref_columns}
    children = {(fk.schema, fk.table, c) for fk in foreign_keys for c in fk.columns}

    seen: set[Node] = set()
    for node in sorted(rules):
        if node not in group_of or node in seen:
            continue
        group = sorted(group_of[node])
        seen.update(group)
        name = f"{node[0]}.{node[1]}"
        label = ", ".join(".".join(n) for n in group)
        roots = [n for n in group if n in parents and n not in children]
        planned = [n for n in roots if n in rules] + [n for n in group if n in rules]
        chosen: MaskRule = rules[planned[0]]
        different = {rules[n].method for n in group if n in rules} - {chosen.method}
        if different:
            if planned[0] not in roots:
                result.errors.append((name, f"linked columns ({label}) have different methods: use one"))
                continue
            result.warnings.append((name, f"linked columns use the parent key's method '{chosen.method}'"))
        if chosen.method not in LINKABLE:
            result.errors.append((name, f"{node[2]}: a foreign key column needs a method that keeps values "
                                        f"distinct ({', '.join(LINKABLE)}), not '{chosen.method}'"))
            continue
        columns = []
        for schema, table, column in group:
            found = by_name[(schema, table)].column(column) if (schema, table) in by_name else None
            if found is None:
                result.errors.append((f"{schema}.{table}",
                                      f"linked column {column} is not accessible to this user"))
            else:
                columns.append(found)
        if len(columns) != len(group):
            continue
        if len({c.kind for c in columns}) > 1:
            result.errors.append((name, f"linked columns have different data types: {label}"))
            continue
        shape = _narrowest(columns)
        for member in group:
            result.linked.add(member)
            result.shapes[member] = shape
            if member not in rules:
                result.warnings.append((f"{member[0]}.{member[1]}",
                                        f"{member[2]} is added to the plan: linked by a foreign key"))
            result.plan.add(member[0], member[1],
                            MaskRule(member[2], chosen.method, dict(chosen.params), chosen.category))

    for fk in foreign_keys:
        touched = any((fk.schema, fk.table, c) in result.linked for c in fk.columns)
        if touched:
            result.constraints.append(fk)
    return result
