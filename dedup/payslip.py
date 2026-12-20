"""The payslip used in the attack demo.

A payslip is a classic predictable file: everyone at the company gets the same
template, and only a few fields differ. An attacker who knows the template and
the employee's name only has to guess the salary.
"""
LO, HI = 50_000, 200_000

TEMPLATE = ("ACME LTD - MONTHLY PAYSLIP\n"
            "Employee: {name}\n"
            "Period: 2026-11\n"
            "Department: Operations\n"
            "Annual salary (CAD): {salary}\n"
            "This document is confidential.\n")


def payslip(name: str, salary: int) -> bytes:
    return TEMPLATE.format(name=name, salary=salary).encode()
