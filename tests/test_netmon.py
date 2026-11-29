#!/usr/bin/env python3
"""Unit tests for netmon.py and netmon_report.py (standard library only)."""

import os
import tempfile
import unittest
from unittest.mock import patch

import netmon
import netmon_report


class TestNetmonHelpers(unittest.TestCase):
    def test_sparkline_zero_and_nonzero(self) -> None:
        empty = netmon.make_sparkline([], width=10)
        self.assertEqual(len(empty), 10)
        zeros = netmon.make_sparkline([0.0, 0.0, 0.0], width=5)
        self.assertEqual(zeros, "  ▁▁▁")
        spikes = netmon.make_sparkline([0.0, 10.0, 100.0], width=3)
        self.assertEqual(spikes[0], "▁")
        self.assertEqual(spikes[-1], "█")

    def test_determine_link_up(self) -> None:
        self.assertFalse(
            netmon.determine_link_up({"lo": "unknown", "eth0": "down"}, {"lo": "127.0.0.1", "eth0": "-"})
        )
        self.assertTrue(
            netmon.determine_link_up({"lo": "unknown", "eth0": "up"}, {"lo": "127.0.0.1", "eth0": "-"})
        )
        self.assertTrue(
            netmon.determine_link_up({"lo": "unknown", "eth1": "unknown"}, {"lo": "127.0.0.1", "eth1": "10.0.0.5"})
        )

    def test_alert_cooldown_and_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "events.log")
            mgr = netmon.AlertManager(events_log_path=log_path, cooldown=10.0, bell=False)
            try:
                a1 = mgr.trigger("rx_limit", "RX_SPEED", "High RX", now_mono=100.0, ts_str="2026-11-19 20:00:00")
                a2 = mgr.trigger("rx_limit", "RX_SPEED", "High RX", now_mono=105.0, ts_str="2026-11-19 20:00:05")
                a3 = mgr.trigger("rx_limit", "RX_SPEED", "High RX", now_mono=111.0, ts_str="2026-11-19 20:00:11")
                self.assertIsNotNone(a1)
                self.assertIsNone(a2)
                self.assertIsNotNone(a3)
                self.assertEqual(mgr.total_alerts, 2)
            finally:
                mgr.close()

            with open(log_path, "r", encoding="utf-8") as fh:
                lines = fh.read().strip().splitlines()
            self.assertEqual(len(lines), 2)

    def test_alert_per_interface_and_type_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "events.log")
            mgr = netmon.AlertManager(events_log_path=log_path, cooldown=10.0, bell=False)
            try:
                # eth0 RX_SPEED triggers at t=100
                self.assertIsNotNone(
                    mgr.check_threshold("eth0", "RX_SPEED", 200.0, 100.0, "eth0 RX", 100.0, "t1")
                )
                # eth1 RX_SPEED is independent and triggers at t=101
                self.assertIsNotNone(
                    mgr.check_threshold("eth1", "RX_SPEED", 200.0, 100.0, "eth1 RX", 101.0, "t2")
                )
                # eth0 TX_SPEED is a different alert type on eth0 and triggers at t=102
                self.assertIsNotNone(
                    mgr.check_threshold("eth0", "TX_SPEED", 200.0, 100.0, "eth0 TX", 102.0, "t3")
                )
                # eth0 RX_SPEED drops below limit at t=103, then spikes at t=104 (still in cooldown) -> blocked
                self.assertIsNone(
                    mgr.check_threshold("eth0", "RX_SPEED", 50.0, 100.0, "eth0 RX", 103.0, "t4")
                )
                self.assertIsNone(
                    mgr.check_threshold("eth0", "RX_SPEED", 200.0, 100.0, "eth0 RX", 104.0, "t5")
                )
                # After cooldown passes (t=111), eth0 RX_SPEED triggers again
                self.assertIsNotNone(
                    mgr.check_threshold("eth0", "RX_SPEED", 200.0, 100.0, "eth0 RX", 111.0, "t6")
                )
                self.assertEqual(mgr.total_alerts, 4)
            finally:
                mgr.close()

    def test_alert_hysteresis_requires_drop_below_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "events.log")
            mgr = netmon.AlertManager(events_log_path=log_path, cooldown=5.0, bell=False)
            try:
                # Exceeds limit -> fires once
                self.assertIsNotNone(
                    mgr.check_threshold("aggregate", "USAGE", 10.0, 5.0, "Usage 1", 10.0, "t1")
                )
                # Still above limit even after cooldown -> must NOT repeat
                self.assertIsNone(
                    mgr.check_threshold("aggregate", "USAGE", 12.0, 5.0, "Usage 2", 20.0, "t2")
                )
                self.assertIsNone(
                    mgr.check_threshold("aggregate", "USAGE", 15.0, 5.0, "Usage 3", 50.0, "t3")
                )
                # Drops back to/below limit -> resets latch
                self.assertIsNone(
                    mgr.check_threshold("aggregate", "USAGE", 5.0, 5.0, "Usage ok", 51.0, "t4")
                )
                # Exceeds again after cooldown -> fires
                self.assertIsNotNone(
                    mgr.check_threshold("aggregate", "USAGE", 6.0, 5.0, "Usage 4", 52.0, "t5")
                )
                self.assertEqual(mgr.total_alerts, 2)
            finally:
                mgr.close()

    def test_recent_alerts_max_5_newest_first_and_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "events.log")
            mgr = netmon.AlertManager(events_log_path=log_path, cooldown=0.0, bell=False)
            try:
                for i in range(1, 8):
                    mgr.trigger("k", f"T{i}", f"msg-{i}", now_mono=float(i), ts_str=f"ts-{i}")
                total, recent = mgr.snapshot()
                self.assertEqual(total, 7)
                self.assertEqual(len(recent), 5)
                self.assertEqual([a["message"] for a in recent], ["msg-7", "msg-6", "msg-5", "msg-4", "msg-3"])

                # Also verify clear() resets list and counter while preserving threshold latch
                mgr.check_threshold("aggregate", "USAGE", 10.0, 5.0, "usage", 10.0, "ts-u1")
                mgr.clear()
                total_after, recent_after = mgr.snapshot()
                self.assertEqual(total_after, 0)
                self.assertEqual(recent_after, [])
                # Still above limit -> must not immediately re-fire after clear
                self.assertIsNone(
                    mgr.check_threshold("aggregate", "USAGE", 12.0, 5.0, "usage", 20.0, "ts-u2")
                )
            finally:
                mgr.close()

    def test_ss_top_programs_parsing(self) -> None:
        fake_stdout = "\n".join(
            [
                'tcp 0 0 127.0.0.1:443 127.0.0.1:50001 users:(("nginx",pid=10,fd=5),("nginx",pid=11,fd=5))',
                'tcp 0 0 127.0.0.1:443 127.0.0.1:50002 users:(("nginx",pid=10,fd=6))',
                'tcp 0 0 10.0.0.2:443 1.1.1.1:443 users:(("curl",pid=22,fd=3))',
                'tcp 0 0 10.0.0.2:22 10.0.0.1:51000 users:(("sshd",pid=33,fd=4))',
                'tcp 0 0 10.0.0.2:80 10.0.0.1:51001 users:(("python3",pid=44,fd=7))',
            ]
        )

        class FakeProc:
            returncode = 0
            stdout = fake_stdout

        with patch("subprocess.run", return_value=FakeProc()):
            top, total, note = netmon.get_top_programs_by_connections(limit=3)
        self.assertEqual(total, 5)
        self.assertIsNone(note)
        self.assertEqual(len(top), 3)
        self.assertEqual(top[0], {"program": "nginx", "connections": 2})


class TestNetmonReport(unittest.TestCase):
    def test_empty_and_zero_traffic_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            empty_csv = os.path.join(tmp, "empty.csv")
            open(empty_csv, "w", encoding="utf-8").close()
            summary = netmon_report.load_and_summarize(empty_csv, include_lo=False)
            self.assertEqual(summary["sample_ticks"], 0)
            html_doc = netmon_report.render_report_html(summary, "Empty Test", empty_csv)
            self.assertIn("No samples recorded", html_doc)

            zero_csv = os.path.join(tmp, "zero.csv")
            with open(zero_csv, "w", encoding="utf-8") as fh:
                fh.write(",".join(netmon.CSV_HEADERS) + "\n")
                fh.write("2026-11-19 20:00:00,1.0,OFFLINE,eth0,down,-,0,0,0,0,0,0,0,0,0,0\n")
                fh.write("2026-11-19 20:00:01,2.0,OFFLINE,eth0,down,-,0,0,0,0,0,0,0,0,0,0\n")
            z_summary = netmon_report.load_and_summarize(zero_csv, include_lo=False)
            self.assertEqual(z_summary["sample_ticks"], 2)
            self.assertEqual(z_summary["peak_rx_kbps"], 0.0)
            z_html = netmon_report.render_report_html(z_summary, "Zero Test", zero_csv)
            self.assertIn("<svg", z_html)


if __name__ == "__main__":
    unittest.main()
