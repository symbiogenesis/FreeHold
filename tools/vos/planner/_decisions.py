# SPDX-License-Identifier: Apache-2.0
# Adapted from ArenaPlan for FreeHold.
"""Resource accounting over natural numbers, as in the ArenaPlan credit model."""


def required_before(take: bool, amount: int, required_after: int) -> int:
    return amount + required_after if take else max(0, required_after - amount)


def credit_step(take: bool, amount: int, balance: int) -> int:
    """Encode the new balance plus one. Zero signals an overdraft."""
    if take:
        return balance - amount + 1 if amount <= balance else 0
    return balance + amount + 1


def within_deadline(release_start: int, barrier_end: int, deadline: int) -> bool:
    return release_start <= barrier_end <= release_start + deadline


def budget_findings(footprint: int, peak: int, reserved: int, capacity: int) -> int:
    return int(not footprint <= reserved <= capacity) + 2 * int(peak > reserved)
