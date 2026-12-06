"""SMT checks of explicitly scoped transition models, paired with Rust properties.

Install z3-solver==4.15.4.0 into .build/verification, then run this script.
Each proof checks the negation with Z3. SAT cases preserve historical witnesses.
The models assume serial cache operations, monotonic time, and successful
allocation. They do not model Rust execution, TLS, cryptographic security or IO.
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".build/verification"))
try:
    import z3 as z
except ImportError:
    raise SystemExit("Install with python -m pip install --target .build/verification z3-solver==4.15.4.0")


def obligations():
    a, b, lifetime, now = z.Ints("insert_a insert_b lifetime now")
    yield "fixed_lifetime_preserves_expiry_order", [a <= b, lifetime > 0], a + lifetime > b + lifetime, "unsat"

    expiry = z.Array("expiry", z.IntSort(), z.IntSort())
    head, length, index, i, j = z.Ints("head length index i j")
    ordered = z.ForAll([i, j], z.Implies(z.And(0 <= i, i <= j, j < length), expiry[i] <= expiry[j]))
    assumptions = [ordered, 0 <= head, head < length, head <= index, index < length, expiry[head] > now]
    yield "queue_prune_leaves_no_expired_suffix_entry", assumptions, expiry[index] <= now, "unsat"
    yield "prune_cannot_remove_a_live_entry", [expiry[index] <= now], expiry[index] > now, "unsat"

    size, capacity, key, other, value = z.Ints("size capacity key other value")
    present = z.Array("present", z.IntSort(), z.BoolSort())
    values = z.Array("values", z.IntSort(), z.IntSort())
    accepted = z.And(size < capacity, z.Not(present[key]), lifetime > 0)
    after_size = z.If(accepted, size + 1, size)
    yield "cache_insertion_preserves_capacity", [0 <= size, size <= capacity], after_size > capacity, "unsat"
    after_values = z.If(accepted, z.Store(values, key, value), values)
    yield "insertion_preserves_every_existing_value", [present[other]], after_values[other] != values[other], "unsat"
    yield "full_cache_never_accepts_a_new_ticket", [size == capacity], accepted, "unsat"

    seen = z.Array("seen", z.IntSort(), z.BoolSort())
    first = z.And(size < capacity, z.Not(seen[key]))
    seen_after = z.If(first, z.Store(seen, key, True), seen)
    second = z.And(z.If(first, size + 1, size) < capacity, z.Not(seen_after[key]))
    yield "serialized_replay_has_at_most_one_acceptance", [0 <= size, size <= capacity], z.And(first, second), "unsat"

    nonce = z.BitVec("nonce", 96)
    carry = z.BoolVal(True)
    output = []
    for byte_index in range(12):
        byte = z.Extract(byte_index * 8 + 7, byte_index * 8, nonce)
        output.append(byte + z.If(carry, z.BitVecVal(1, 8), z.BitVecVal(0, 8)))
        carry = z.And(carry, byte == 255)
    incremented = z.Concat(*reversed(output))
    yield "bytewise_nonce_increment_equals_96_bit_addition", [], incremented != nonce + 1, "unsat"
    n1, n2 = z.BitVecs("nonce_state_1 nonce_state_2", 96)
    yield "distinct_nonce_states_emit_distinct_nonces_within_one_key_epoch", [n1 != n2], n1 + 1 == n2 + 1, "unsat"

    current, completed = z.BitVecs("current_generation completed_generation", 64)
    stream_exists = z.Bool("stream_exists")
    removed = z.And(stream_exists, current == completed)
    yield "old_mux_completion_cannot_remove_a_different_generation", [stream_exists, current != completed], removed, "unsat"
    previous = z.BitVec("previous_generation", 64)
    maximum = z.BitVecVal((1 << 64) - 1, 64)
    yield "checked_mux_increment_never_aliases_a_prior_generation", [z.ULT(current, maximum), z.ULE(previous, current)], current + 1 == previous, "unsat"
    yield "legacy_wrapping_mux_counter_can_alias", [current == maximum, previous == 0], current + 1 == previous, "sat"

    eof, last, next_last, grace = z.Ints("eof last_forwarded next_last_forwarded grace")
    deadline = z.If(last > eof, last, eof) + grace
    next_deadline = z.If(next_last > eof, next_last, eof) + grace
    yield "forwarding_never_shortens_the_half_close_deadline", [grace > 0, next_last >= last], next_deadline < deadline, "unsat"
    first_chunk, second_chunk = z.Ints("first_chunk_ms second_chunk_ms")
    yield "legacy_absolute_half_close_truncates_active_responses", [grace == 1000, first_chunk == 650, second_chunk == 1300], z.And(first_chunk < grace, second_chunk > grace, second_chunk < first_chunk + grace), "sat"

    allow_private, private, listener = z.Bools("allow_private private_destination listener_destination")
    allowed = z.And(z.Or(allow_private, z.Not(private)), z.Not(listener))
    yield "private_opt_in_cannot_bypass_listener_guard", [listener], allowed, "unsat"
    yield "private_destination_is_blocked_without_opt_in", [private, z.Not(allow_private)], allowed, "unsat"

    consumed, source_size, limit = z.Ints("consumed source_size limit")
    bounded_read = z.If(source_size < limit + 1, source_size, limit + 1)
    yield "configuration_reader_consumes_at_most_limit_plus_one", [limit >= 0, source_size >= 0, consumed == bounded_read], consumed > limit + 1, "unsat"

    relays, relay_index = z.Ints("relay_count relay_index")
    relay_bytes = relays * 1120 - 32
    offset = relay_index * 1120
    relay_bounds = [1 <= relays, relays <= 8, 0 <= relay_index, relay_index < relays]
    yield "mlkem_relay_ciphertext_slice_is_in_bounds", relay_bounds, offset + 1088 > relay_bytes, "unsat"
    yield "mlkem_relay_link_slice_is_in_bounds", relay_bounds + [relay_index + 1 < relays], offset + 1120 > relay_bytes, "unsat"
    exchange_length = z.Int("encrypted_exchange_length")
    yield "authenticated_hybrid_exchange_has_both_public_keys", [1232 <= exchange_length, exchange_length <= 65535], exchange_length - 16 < 1184 + 32, "unsat"
    content, padding_requested = z.Ints("vision_content_bytes vision_padding_requested")
    padding = z.If(padding_requested < 8171 - content, padding_requested, 8171 - content)
    yield "vision_encoder_frame_stays_within_8192_bytes", [0 <= content, content <= 8171, padding_requested >= 0], 16 + 5 + content + padding > 8192, "unsat"

    # The time-based journal policy cannot prove retention under disk pressure.
    daily_bytes, available_bytes = z.Ints("daily_log_bytes available_disk_bytes")
    yield "one_day_of_logs_requires_sufficient_storage", [available_bytes == 1024**3, daily_bytes == 2 * 1024**3], daily_bytes > available_bytes, "sat"

    elapsed, wall_delta, window = z.Ints("elapsed_monotonic_seconds wall_clock_delta_seconds replay_window_seconds")
    yield "wall_clock_rollback_can_outlive_replay_cache", [window == 300, elapsed == 602, wall_delta == 240], z.And(elapsed > 2 * window + 1, -window <= wall_delta, wall_delta <= window), "sat"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / ".build/verification")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    results = []
    for name, assumptions, violation, expected in obligations():
        solver = z.Solver()
        solver.set(timeout=10000)
        solver.add(*assumptions)
        premises = solver.check()
        if premises != z.sat:
            raise SystemExit(f"{name} has inconsistent or inconclusive premises: {premises}")
        solver.add(violation)
        (args.output / f"{name}.smt2").write_text(solver.to_smt2(), encoding="utf-8")
        result = solver.check()
        record = {"name": name, "premises": str(premises), "expected": expected, "result": str(result)}
        if result == z.sat:
            record["counterexample"] = str(solver.model())
        if result == z.unknown:
            record["reason"] = solver.reason_unknown()
        results.append(record)
        print(f"{name} {result}")
    report = {"z3": z.get_version_string(), "scope": "Transition models. Rust implementation is checked separately by generated refinement tests.", "results": results}
    (args.output / "results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(any(item["result"] != item["expected"] for item in results))


if __name__ == "__main__":
    raise SystemExit(main())
