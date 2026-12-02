import unittest

from helpers import make_record
from agentsod.conditions import eval_condition, eval_function_on_record
from agentsod.model import Condition, Function

R = make_record("r1", "a1", "tool", {"operation": "Approve_Payment", "connector": ["SAP", "http"],
                                     "note": ""})


def C(field, op, value=None, nxt="AND"):
    return Condition(field, op, value, nxt)


class Operators(unittest.TestCase):
    CASES = [
        # (field, op, value, expected)
        ("operation", "EQUALS", "approve_payment", True),          # case-insensitive
        ("operation", "EQUALS", "approve", False),
        ("operation", "NOT_EQUALS", "read_invoice", True),
        ("operation", "NOT_EQUALS", "APPROVE_PAYMENT", False),
        ("operation", "CONTAINS", "pay", True),
        ("operation", "CONTAINS", "vendor", False),
        ("operation", "NOT_CONTAINS", "vendor", True),
        ("operation", "NOT_CONTAINS", "approve", False),
        ("connector", "IN", ["http", "smtp"], True),               # multi-valued: any value
        ("connector", "IN", ["smtp"], False),
        ("connector", "NOT_IN", ["smtp"], True),
        ("connector", "NOT_IN", ["sap"], False),                   # some value is in the list
        ("operation", "REGEX", r"^approve_", True),
        ("operation", "REGEX", r"payment$x", False),
        ("operation", "EXISTS", None, True),
        ("note", "EXISTS", None, False),                           # present but empty
    ]

    def test_operator_table(self):
        for field, op_, val, exp in self.CASES:
            with self.subTest(field=field, op=op_, value=val):
                self.assertEqual(eval_condition(C(field, op_, val), R), exp)

    def test_missing_field_is_false_for_every_operator(self):
        for op_ in ("EQUALS", "NOT_EQUALS", "CONTAINS", "NOT_CONTAINS", "IN", "NOT_IN", "REGEX", "EXISTS"):
            with self.subTest(op=op_):
                self.assertFalse(eval_condition(C("absent", op_, ["x"] if "IN" in op_ else "x"), R))

    def test_negation_is_record_level(self):
        # NOT_EQUALS asks about THIS record; it never means "no record in the context has x"
        other = make_record("r2", "a1", "tool", {"operation": "read_invoice"})
        f = Function("f", (C("operation", "NOT_EQUALS", "approve_payment"),))
        self.assertFalse(eval_function_on_record(f, R))
        self.assertTrue(eval_function_on_record(f, other))


class Folding(unittest.TestCase):
    def test_left_fold_has_no_precedence(self):
        # a OR b AND c is ((a OR b) AND c) here, not (a OR (b AND c))
        a = C("operation", "EQUALS", "approve_payment", "OR")   # True
        b = C("operation", "EQUALS", "zzz", "AND")              # False
        c = C("connector", "EQUALS", "smtp")                    # False
        f = Function("f", (a, b, c))
        self.assertFalse(eval_function_on_record(f, R))         # (T or F) and F = F

    def test_and_or_chains(self):
        t = C("operation", "CONTAINS", "pay")
        fl = C("operation", "CONTAINS", "zzz")
        for conds, exp in [((t,), True), ((fl,), False),
                           ((C(t.field, t.op, t.value, "AND"), t), True),
                           ((C(t.field, t.op, t.value, "AND"), fl), False),
                           ((C(fl.field, fl.op, fl.value, "OR"), t), True),
                           ((C(fl.field, fl.op, fl.value, "OR"), fl), False)]:
            with self.subTest(conds=conds):
                self.assertEqual(eval_function_on_record(Function("f", conds), R), exp)

    def test_empty_function_is_false(self):
        self.assertFalse(eval_function_on_record(Function("f", ()), R))


if __name__ == "__main__":
    unittest.main()
