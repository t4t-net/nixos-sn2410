"""Unit tests for tc-flower-ctl."""

from __future__ import annotations

import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from typing import Any

from tc_flower_ctl.cli import (
    CommandResult,
    apply_config,
    build_parser,
    collect_metrics,
    make_http_server,
    parse_interval,
    run_textfile_loop,
    stop_config,
    wait_for_interfaces,
)


class FakeTcRunner:
    """Realistic in-memory tc simulator matching Linux iproute2 behavior."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        # iface -> {"ingress": int|None, "egress": int|None}
        self.qdiscs: dict[str, dict[str, int | None]] = {}
        # block_id -> {(chain, pref): [entry_dict, ...]}
        self.blocks: dict[int, dict[tuple[int, int], list[dict[str, Any]]]] = {}
        # Extra unmanaged interfaces that keep a block alive across stop/detach tests.
        self.pinned_blocks: set[int] = set()
        self.fail_on_add_substring: str | None = None
        self.fail_on_replace_substring: str | None = None
        self.fail_qdisc_add_once: set[str] = set()
        self.fail_show_blocks: set[int] = set()
        self.invalid_json_blocks: set[int] = set()

    def _attached_blocks(self) -> set[int]:
        out: set[int] = set(self.pinned_blocks)
        for q in self.qdiscs.values():
            if q.get("ingress") is not None:
                out.add(int(q["ingress"]))
            if q.get("egress") is not None:
                out.add(int(q["egress"]))
        return out

    def run(self, args: list[str]) -> CommandResult:
        self.calls.append(list(args))

        if args[:3] == ["-j", "qdisc", "show"]:
            iface = args[4]
            if iface not in self.qdiscs:
                return CommandResult(0, "[]\n", "")
            q = self.qdiscs[iface]
            obj: dict[str, Any] = {"kind": "clsact", "handle": "ffff:", "options": {}}
            if q.get("ingress") is not None:
                obj["ingress_block"] = q["ingress"]
            if q.get("egress") is not None:
                obj["egress_block"] = q["egress"]
            return CommandResult(0, json.dumps([obj]) + "\n", "")

        if args[:2] == ["qdisc", "del"]:
            iface = args[3]
            old = self.qdiscs.pop(iface, None)
            if old is None:
                return CommandResult(
                    2, "", "Error: Cannot delete qdisc with handle of zero."
                )
            attached = self._attached_blocks()
            for bid in list(self.blocks):
                if bid not in attached:
                    del self.blocks[bid]
            return CommandResult(0, "", "")

        if args[:2] == ["qdisc", "add"]:
            iface = args[3]
            if iface in self.fail_qdisc_add_once:
                self.fail_qdisc_add_once.remove(iface)
                return CommandResult(2, "", "RTNETLINK answers: Invalid argument\n")
            ingress = None
            egress = None
            i = 4
            while i < len(args):
                if args[i] == "ingress_block":
                    ingress = int(args[i + 1])
                    i += 2
                elif args[i] == "egress_block":
                    egress = int(args[i + 1])
                    i += 2
                else:
                    i += 1
            self.qdiscs[iface] = {"ingress": ingress, "egress": egress}
            if ingress is not None:
                self.blocks.setdefault(ingress, {})
            if egress is not None:
                self.blocks.setdefault(egress, {})
            return CommandResult(0, "", "")

        if (args[:4] == ["-j", "filter", "show", "block"]) or (
            args[:5] == ["-j", "-s", "filter", "show", "block"]
        ):
            bid = int(args[-1])
            if bid in self.fail_show_blocks:
                return CommandResult(1, "", f'Cannot find block "{bid}"\n')
            if bid in self.invalid_json_blocks:
                return CommandResult(0, "{broken json", "")
            if bid not in self.blocks:
                return CommandResult(1, "", f'Cannot find block "{bid}"\n')
            entries: list[dict[str, Any]] = []
            for (_chain, _pref), items in sorted(self.blocks[bid].items()):
                if items:
                    first = items[0]
                    entries.append(
                        {
                            "protocol": first["protocol"],
                            "pref": first["pref"],
                            "kind": first["kind"],
                            "chain": first["chain"],
                        }
                    )
                entries.extend(items)
            return CommandResult(0, json.dumps(entries) + "\n", "")

        if args[:3] in (["filter", "add", "block"], ["filter", "replace", "block"]):
            is_replace = args[1] == "replace"
            joined = " ".join(args)
            if (
                not is_replace
                and self.fail_on_add_substring
                and self.fail_on_add_substring in joined
            ):
                return CommandResult(
                    2, "", "RTNETLINK answers: No space left on device\n"
                )
            if (
                is_replace
                and self.fail_on_replace_substring
                and self.fail_on_replace_substring in joined
            ):
                return CommandResult(
                    2, "", "RTNETLINK answers: No space left on device\n"
                )
            bid = int(args[3])
            proto = args[args.index("protocol") + 1]
            # Mirror kernel normalization for 802.1q -> 802.1Q.
            proto_out = "802.1Q" if proto.lower() == "802.1q" else proto
            pref = int(args[args.index("pref") + 1])
            chain = int(args[args.index("chain") + 1]) if "chain" in args else 0
            handle = (
                int(args[args.index("handle") + 1], 0) if "handle" in args else 1
            )
            slot = (chain, pref)
            existing = self.blocks.setdefault(bid, {}).get(slot, [])
            if is_replace and existing:
                if existing[0]["protocol"].lower() != proto_out.lower():
                    return CommandResult(
                        2, "", "Error: Protocol mismatch for filter with specified priority.\n"
                    )
                # Replace handle in place.
                existing = [e for e in existing if e["options"]["handle"] != handle]
            entry = {
                "protocol": proto_out,
                "pref": pref,
                "kind": "flower",
                "chain": chain,
                "options": {
                    "handle": handle,
                    "in_hw": "skip_sw" in args,
                    "actions": [
                        {
                            "order": 1,
                            "kind": "gact",
                            "stats": {
                                "packets": 0,
                                "bytes": 0,
                                "drops": 0,
                                "overlimits": 0,
                            },
                        }
                    ],
                },
            }
            existing.append(entry)
            self.blocks[bid][slot] = existing
            return CommandResult(0, "", "")

        if args[:3] == ["filter", "del", "block"]:
            bid = int(args[3])
            if bid not in self.blocks:
                return CommandResult(1, "", f'Cannot find block "{bid}"\n')
            # Match real Linux tc: omitting `chain` defaults to chain 0 ONLY!
            chain = int(args[args.index("chain") + 1]) if "chain" in args else 0
            if "pref" in args:
                pref = int(args[args.index("pref") + 1])
                self.blocks[bid].pop((chain, pref), None)
            else:
                for slot in [s for s in self.blocks[bid] if s[0] == chain]:
                    del self.blocks[bid][slot]
            return CommandResult(0, "", "")

        raise AssertionError(f"unexpected tc invocation: {args}")


def _make_rule(
    block_id: int,
    *,
    name: str,
    pref: int,
    chain: int = 0,
    protocol: str = "ip",
    dst_port: int = 9100,
    action: str = "drop",
) -> dict[str, Any]:
    return {
        "chain": chain,
        "pref": pref,
        "handle": 1,
        "name": name,
        "protocol": protocol,
        "tokens": [
            "filter",
            "add",
            "block",
            str(block_id),
            "protocol",
            protocol,
            "pref",
            str(pref),
            "chain",
            str(chain),
            "handle",
            "0x1",
            "flower",
            "skip_sw",
            "ip_proto",
            "tcp",
            "dst_port",
            str(dst_port),
            "action",
            action,
        ],
    }


def _iface_set(ifaces: list[str]):
    present = set(ifaces)
    return lambda name: name in present


class TcFlowerCtlTests(unittest.TestCase):
    def test_parse_interval(self) -> None:
        self.assertEqual(parse_interval("15s"), 15.0)
        self.assertEqual(parse_interval("1m"), 60.0)
        self.assertEqual(parse_interval("500ms"), 0.5)
        self.assertEqual(parse_interval("2h"), 7200.0)
        self.assertEqual(parse_interval("10"), 10.0)
        for bad in ["", "0s", "-5s", "0.001ms", "50ms", "15w", "15 s", "abc"]:
            with self.assertRaises(ValueError):
                parse_interval(bad)

    def test_cli_parser(self) -> None:
        args = build_parser().parse_args(
            ["--config", "/tmp/c.json", "export-http", "--port", "9942", "--include-pref-label"]
        )
        self.assertEqual(args.command, "export-http")
        self.assertEqual(args.port, 9942)
        self.assertTrue(args.include_pref_label)

    def test_wait_for_interfaces_timeout(self) -> None:
        ticks = [0.0]

        def fake_mono() -> float:
            return ticks[0]

        def fake_sleep(dt: float) -> None:
            ticks[0] += dt

        with self.assertRaisesRegex(RuntimeError, "swp1"):
            wait_for_interfaces(
                ["swp1"],
                timeout=1.0,
                iface_exists=lambda _name: False,
                monotonic=fake_mono,
                sleep=fake_sleep,
            )

    def test_qdisc_exact_block_id_direction_removal_and_interface_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1", "swp2"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg1 = {
                "interfaces": {
                    "swp1": {"ingress": 22, "egress": 23},
                    "swp2": {"ingress": 22, "egress": None},
                },
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "in",
                        "rules": [_make_rule(22, name="r1", pref=100)],
                    },
                    "23": {
                        "id": 23,
                        "name": "out",
                        "rules": [_make_rule(23, name="r2", pref=100)],
                    },
                },
            }
            apply_config(cfg1, state_dir=state, runner=runner, iface_exists=ifaces)
            self.assertEqual(runner.qdiscs["swp1"], {"ingress": 22, "egress": 23})
            self.assertEqual(runner.qdiscs["swp2"], {"ingress": 22, "egress": None})

            # Change ingress 22 -> 2, remove egress 23, and remove swp2 entirely.
            cfg2 = {
                "interfaces": {"swp1": {"ingress": 2, "egress": None}},
                "blocks": {
                    "2": {
                        "id": 2,
                        "name": "in2",
                        "rules": [_make_rule(2, name="r1", pref=100)],
                    },
                },
            }
            apply_config(cfg2, state_dir=state, runner=runner, iface_exists=ifaces)
            self.assertEqual(runner.qdiscs, {"swp1": {"ingress": 2, "egress": None}})
            self.assertNotIn(22, runner.blocks)
            self.assertNotIn(23, runner.blocks)

    def test_qdisc_add_failure_rolls_back_previous_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg1 = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {"id": 22, "name": "in", "rules": [_make_rule(22, name="r1", pref=100)]}
                },
            }
            apply_config(cfg1, state_dir=state, runner=runner, iface_exists=ifaces)

            runner.fail_qdisc_add_once.add("swp1")
            cfg2 = {
                "interfaces": {"swp1": {"ingress": 22, "egress": 23}},
                "blocks": {
                    "22": {"id": 22, "name": "in", "rules": [_make_rule(22, name="r1", pref=100)]},
                    "23": {"id": 23, "name": "out", "rules": []},
                },
            }
            with self.assertRaisesRegex(RuntimeError, "failed to attach clsact"):
                apply_config(cfg2, state_dir=state, runner=runner, iface_exists=ifaces)
            # Previous binding (ingress 22) was restored!
            self.assertEqual(runner.qdiscs["swp1"], {"ingress": 22, "egress": None})

    def test_hitless_reconcile_uses_replace_and_preserves_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1", "swp2"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg1 = {
                "interfaces": {
                    "swp1": {"ingress": 22, "egress": None},
                    "swp2": {"ingress": 22, "egress": None},
                },
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="keep-me", pref=100, dst_port=9100),
                            _make_rule(22, name="edit-same-proto", pref=110, dst_port=23),
                            _make_rule(22, name="edit-diff-proto", pref=120, protocol="ip", dst_port=445),
                            _make_rule(22, name="drop-me", pref=130, dst_port=139),
                        ],
                    }
                },
            }
            c1 = apply_config(cfg1, state_dir=state, runner=runner, iface_exists=ifaces)
            self.assertEqual(c1, {"unchanged": 0, "added": 4, "updated": 0, "deleted": 0})
            runner.blocks[22][(0, 100)][0]["options"]["actions"][0]["stats"]["packets"] = 4242

            runner.calls.clear()
            cfg2 = {
                "interfaces": {
                    "swp1": {"ingress": 22, "egress": None},
                    "swp2": {"ingress": 22, "egress": None},
                },
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="keep-me", pref=100, dst_port=9100),
                            _make_rule(22, name="edit-same-proto", pref=110, dst_port=25),
                            _make_rule(22, name="edit-diff-proto", pref=120, protocol="ipv6", dst_port=445),
                            _make_rule(22, name="new-rule", pref=140, dst_port=161),
                        ],
                    }
                },
            }
            c2 = apply_config(cfg2, state_dir=state, runner=runner, iface_exists=ifaces)
            self.assertEqual(c2, {"unchanged": 1, "added": 1, "updated": 2, "deleted": 1})

            # Same-protocol update used in-place `tc filter replace`, NOT del+add!
            self.assertNotIn(
                ["filter", "del", "block", "22", "chain", "0", "pref", "110"],
                runner.calls,
            )
            self.assertTrue(
                any(c[:2] == ["filter", "replace"] and "110" in c for c in runner.calls)
            )
            # Different-protocol update used del+add!
            self.assertIn(
                ["filter", "del", "block", "22", "chain", "0", "pref", "120"],
                runner.calls,
            )
            # Counter on untouched rule survived!
            self.assertEqual(
                runner.blocks[22][(0, 100)][0]["options"]["actions"][0]["stats"]["packets"],
                4242,
            )

    def test_partial_failure_preserves_unvisited_to_update_in_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg1 = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="r1", pref=100, dst_port=9100),
                            _make_rule(22, name="r2", pref=110, dst_port=23),
                        ],
                    }
                },
            }
            apply_config(cfg1, state_dir=state, runner=runner, iface_exists=ifaces)

            # Modify r2 (to_update) AND add a bad rule r3 (to_add fails in Step 1).
            runner.fail_on_add_substring = "dst_port 9999"
            cfg2 = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="r1", pref=100, dst_port=9100),
                            _make_rule(22, name="r2", pref=110, dst_port=25),
                            _make_rule(22, name="r3-bad", pref=120, dst_port=9999),
                        ],
                    }
                },
            }
            with self.assertRaisesRegex(RuntimeError, "No space left on device"):
                apply_config(cfg2, state_dir=state, runner=runner, iface_exists=ifaces)

            # r2 was untouched in kernel and MUST still be in state.json!
            saved = json.loads((state / "state.json").read_text(encoding="utf-8"))
            self.assertIn("0:110", saved["blocks"]["22"])

            # Reverting to cfg1 must see BOTH r1 and r2 as unchanged (0 deletes/replaces)!
            runner.fail_on_add_substring = None
            c_revert = apply_config(cfg1, state_dir=state, runner=runner, iface_exists=ifaces)
            self.assertEqual(c_revert, {"unchanged": 2, "added": 0, "updated": 0, "deleted": 0})

    def test_update_failure_rolls_back_diff_proto_slot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg1 = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="keep", pref=100, dst_port=9100),
                            _make_rule(22, name="update-fail", pref=110, protocol="ip", dst_port=23),
                        ],
                    }
                },
            }
            apply_config(cfg1, state_dir=state, runner=runner, iface_exists=ifaces)

            runner.fail_on_add_substring = "dst_port 9999"
            cfg2 = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="keep", pref=100, dst_port=9100),
                            _make_rule(22, name="update-fail", pref=110, protocol="ipv6", dst_port=9999),
                        ],
                    }
                },
            }
            with self.assertRaisesRegex(RuntimeError, "No space left on device"):
                apply_config(cfg2, state_dir=state, runner=runner, iface_exists=ifaces)

            self.assertIn((0, 100), runner.blocks[22])
            self.assertIn((0, 110), runner.blocks[22])
            self.assertEqual(runner.blocks[22][(0, 110)][0]["protocol"], "ip")

    def test_multi_chain_stop_and_removed_block_flush_all_chains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1"])
            state = root / "state"
            runner = FakeTcRunner()
            # Pin block 22 so qdisc del does not implicitly destroy it; verifies explicit flush!
            runner.pinned_blocks.add(22)

            cfg = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="c0", pref=100, chain=0),
                            _make_rule(22, name="c1", pref=100, chain=1),
                            _make_rule(22, name="c2", pref=200, chain=2),
                        ],
                    }
                },
            }
            apply_config(cfg, state_dir=state, runner=runner, iface_exists=ifaces)
            self.assertEqual(set(runner.blocks[22].keys()), {(0, 100), (1, 100), (2, 200)})

            # Stopping must flush chain 0, chain 1, AND chain 2!
            stop_config(cfg, state_dir=state, runner=runner)
            self.assertEqual(runner.blocks[22], {})
            self.assertEqual(runner.qdiscs, {})

    def test_higher_chains_added_before_lower_chains(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="c0", pref=100, chain=0),
                            _make_rule(22, name="c5", pref=100, chain=5),
                        ],
                    }
                },
            }
            apply_config(cfg, state_dir=state, runner=runner, iface_exists=ifaces)
            add_calls = [c for c in runner.calls if c[:2] == ["filter", "add"]]
            chains_order = [int(c[c.index("chain") + 1]) for c in add_calls]
            self.assertEqual(chains_order, [5, 0])

    def test_metrics_multi_chain_multi_action_unordered_and_null_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            state = root / "state"
            runner = FakeTcRunner()
            runner.qdiscs["swp1"] = {"ingress": 22, "egress": None}
            runner.blocks[22] = {
                (0, 100): [
                    {
                        "protocol": "ip",
                        "pref": 100,
                        "kind": "flower",
                        "chain": 0,
                        "options": {
                            "handle": 1,
                            "in_hw": True,
                            # Deliberately out-of-order actions + one null stats!
                            "actions": [
                                {
                                    "order": 2,
                                    "kind": "gact",
                                    "stats": {
                                        "packets": 90,
                                        "bytes": 10800,
                                        "drops": 90,
                                        "overlimits": 0,
                                    },
                                },
                                {
                                    "order": 1,
                                    "kind": "police",
                                    "stats": {
                                        "packets": 100,
                                        "bytes": 12000,
                                        "drops": 10,
                                        "overlimits": 10,
                                    },
                                },
                                {
                                    "order": 3,
                                    "kind": "gact",
                                    "stats": None,
                                },
                            ],
                        },
                    }
                ],
                # Non-flower classifier in same block must be ignored!
                (0, 50): [
                    {
                        "protocol": "all",
                        "pref": 50,
                        "kind": "matchall",
                        "chain": 0,
                        "options": {"handle": "0x1", "actions": []},
                    }
                ],
                (1, 100): [
                    {
                        "protocol": "ip",
                        "pref": 100,
                        "kind": "flower",
                        "chain": 1,
                        "options": {
                            "handle": 1,
                            "in_hw": False,
                            "actions": [
                                {
                                    "order": 1,
                                    "kind": "gact",
                                    "stats": {
                                        "packets": 5,
                                        "bytes": 500,
                                        "drops": 5,
                                        "overlimits": 0,
                                    },
                                }
                            ],
                        },
                    }
                ],
            }

            cfg = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [
                            _make_rule(22, name="chain0-police-drop", pref=100, chain=0),
                            _make_rule(22, name="chain1-drop", pref=100, chain=1),
                        ],
                    }
                },
            }

            res = collect_metrics(
                cfg,
                state_dir=state,
                runner=runner,
                include_pref_label=False,
                now=lambda: 1700000000.0,
            )
            self.assertTrue(res.all_ok)
            text = res.text

            self.assertIn("tc_flower_scrape_success 1", text)
            self.assertIn(
                'tc_flower_block_expected_rules{block="uplink",block_id="22"} 2', text
            )
            self.assertIn(
                'tc_flower_block_live_rules{block="uplink",block_id="22"} 2', text
            )
            self.assertNotIn("pref-50", text)
            # Action order sorted: order 1 gives 100 pkts / 12000 bytes; drops = 10 + 90 = 100.
            self.assertIn(
                'tc_flower_rule_packets_total{block="uplink",block_id="22",chain="0",protocol="ip",rule="chain0-police-drop"} 100',
                text,
            )
            self.assertIn(
                'tc_flower_rule_drops_total{block="uplink",block_id="22",chain="0",protocol="ip",rule="chain0-police-drop"} 100',
                text,
            )
            self.assertIn(
                'tc_flower_rule_overlimits_total{block="uplink",block_id="22",chain="0",protocol="ip",rule="chain0-police-drop"} 10',
                text,
            )

    def test_metrics_dedup_keeps_rule_info_and_counters_aligned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            state = root / "state"
            runner = FakeTcRunner()
            runner.qdiscs["swp1"] = {"ingress": 22, "egress": None}
            # Managed rule at pref 100 explicitly named "pref-110", plus unmanaged rule at pref 110!
            runner.blocks[22] = {
                (0, 100): [
                    {
                        "protocol": "ip",
                        "pref": 100,
                        "kind": "flower",
                        "chain": 0,
                        "options": {"handle": 1, "in_hw": True, "actions": []},
                    }
                ],
                (0, 110): [
                    {
                        "protocol": "ip",
                        "pref": 110,
                        "kind": "flower",
                        "chain": 0,
                        "options": {"handle": 1, "in_hw": True, "actions": []},
                    }
                ],
            }
            cfg = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [_make_rule(22, name="pref-110", pref=100)],
                    }
                },
            }
            res = collect_metrics(cfg, state_dir=state, runner=runner, now=lambda: 1.0)
            self.assertIn(
                'tc_flower_rule_info{block="uplink",block_id="22",chain="0",pref="110",protocol="ip",rule="pref-110-p110-h1"} 1',
                res.text,
            )
            self.assertIn(
                'tc_flower_rule_in_hw{block="uplink",block_id="22",chain="0",protocol="ip",rule="pref-110-p110-h1"} 1',
                res.text,
            )

    def test_metrics_surfaces_tc_errors_and_omits_empty_families(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            state = root / "state"
            runner = FakeTcRunner()
            runner.qdiscs["swp1"] = {"ingress": 22, "egress": 23}
            runner.blocks[22] = {}
            runner.blocks[23] = {}
            runner.fail_show_blocks.add(22)
            runner.invalid_json_blocks.add(23)

            cfg = {
                "interfaces": {"swp1": {"ingress": 22, "egress": 23}},
                "blocks": {
                    "22": {"id": 22, "name": "uplink", "rules": []},
                    "23": {"id": 23, "name": "microvm", "rules": []},
                },
            }
            res = collect_metrics(cfg, state_dir=state, runner=runner, now=lambda: 123.0)
            self.assertFalse(res.all_ok)
            self.assertEqual(len(res.errors), 2)
            self.assertIn("tc_flower_scrape_success 0", res.text)
            self.assertNotIn("# TYPE tc_flower_rule_packets_total", res.text)

    def test_http_server_get_head_404_and_textfile_loop_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ifaces = _iface_set(["swp1"])
            state = root / "state"
            runner = FakeTcRunner()

            cfg = {
                "interfaces": {"swp1": {"ingress": 22, "egress": None}},
                "blocks": {
                    "22": {
                        "id": 22,
                        "name": "uplink",
                        "rules": [_make_rule(22, name="drop-9100", pref=100)],
                    }
                },
            }
            apply_config(cfg, state_dir=state, runner=runner, iface_exists=ifaces)

            out_file = root / "textfiles" / "tc-flower.prom"
            stop_ev = threading.Event()

            def stopper() -> None:
                while not out_file.exists():
                    threading.Event().wait(0.01)
                stop_ev.set()

            t = threading.Thread(target=stopper, daemon=True)
            t.start()
            run_textfile_loop(
                cfg,
                state_dir=state,
                out_path=out_file,
                interval=60.0,
                runner=runner,
                stop_event=stop_ev,
            )
            t.join(timeout=2.0)
            self.assertIn('rule="drop-9100"', out_file.read_text(encoding="utf-8"))

            server = make_http_server(
                cfg,
                state_dir=state,
                listen_address="127.0.0.1",
                port=0,
                runner=runner,
            )
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.read(), b"ok\n")
                req_head = urllib.request.Request(
                    f"http://127.0.0.1:{port}/metrics", method="HEAD"
                )
                with urllib.request.urlopen(req_head) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.read(), b"")
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics") as resp:
                    self.assertEqual(resp.status, 200)
                    body = resp.read().decode("utf-8")
                    self.assertIn("tc_flower_scrape_success 1", body)
                    self.assertIn('rule="drop-9100"', body)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/nope")
                self.assertEqual(ctx.exception.code, 404)
                ctx.exception.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
