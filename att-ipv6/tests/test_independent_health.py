"""Forwarding observations survive controller failures and reordered IAIDs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from test_watchdog import load_reconciler, make_watchdog, healthy, _config


class IndependentHealthTests(unittest.TestCase):
  def setUp(self):
    directory = tempfile.TemporaryDirectory()
    self.addCleanup(directory.cleanup)
    self.root = Path(directory.name)
    self.module = load_reconciler()

  def test_observed_mapping_uses_live_bridges_instead_of_iaid_order(self):
    config = {"delegations": [{"id": "a", "bridge": "br10"}, {"id": "b", "bridge": "br20"}]}
    leases = {1: {"prefix": "2001:db8:20::/64"}, 2: {"prefix": "2001:db8:10::/64"}}
    addresses = [{"ifname": "br10", "addr_info": [{"family": "inet6", "local": "2001:db8:10::1", "prefixlen": 64}]},
                 {"ifname": "br20", "addr_info": [{"family": "inet6", "local": "2001:db8:20::1", "prefixlen": 64}]}]
    observed = self.module.observed_assignments(config, leases, addresses)
    self.assertEqual(observed, {"a": leases[2], "b": leases[1]})
    addresses[0]["addr_info"].append({"family": "inet6", "local": "2001:db8:20::1", "prefixlen": 64})
    with self.assertRaises(self.module.ReconcileError):
      self.module.observed_assignments(config, leases, addresses)
    addresses[0]["addr_info"].pop()
    with self.assertRaises(self.module.ReconcileError):
      self.module.observed_assignments(config, leases, addresses[:1])
    addresses[1]["addr_info"] = addresses[0]["addr_info"]
    with self.assertRaises(self.module.ReconcileError):
      self.module.observed_assignments(config, leases, addresses)

  def test_api_failure_leaves_verified_forwarding_visible(self):
    cfg = self.module.validate_config(_config(self.root))
    accept_ra = self.root / "eth9/accept_ra"
    accept_ra.parent.mkdir()
    accept_ra.write_text("2")
    addresses = [{"ifname": "br100", "addr_info": [{"family": "inet6", "local": "2001:db8:100::1", "prefixlen": 64}]}]
    routes = [{"dst": "default", "dev": "eth9", "protocol": "ra", "gateway": "fe80::1"},
              {"dst": "2001:db8:100::/64", "dev": "br100", "protocol": "kernel"}]
    observer = self.module.Reconciler(self.root / "config.json", sysctl_root=self.root)
    with patch.object(self.module, "load_config", return_value=cfg), patch.object(self.module, "load_acquisition", return_value={}), patch.object(self.module, "validate_acquisition", return_value={17: {"prefix": "2001:db8:100::/64"}}), patch.object(observer, "_client_active", return_value=True), patch.object(observer, "_network_state", return_value=(addresses, routes)), patch.object(observer, "_api", side_effect=self.module.ReconcileError("controller unavailable")):
      result = observer.status()
    self.assertTrue(result["network"]["forwarding_ok"])
    self.assertFalse(result["api"]["ok"])
    self.assertEqual(result["acquisition"]["assignments"], {})

  def test_api_failure_does_not_skip_probes_or_restart_a_healthy_client(self):
    guard, clock, status, commands, path = make_watchdog(self.module, self.root)
    healthy(status)
    status["api"]["ok"] = False
    cfg = json.loads(path.read_text())
    cfg["probe_targets"] = ["2001:db8::53"]
    path.write_text(json.dumps(cfg))
    first = guard.process()
    self.assertTrue(first["connectivity_healthy"])
    clock[0] += 120
    result = guard.process()
    self.assertEqual(result["phase"], "blocked")
    self.assertEqual(result["attempts"], 0)
    self.assertTrue(any(isinstance(command, list) and command[0] == "ping" for command in commands))
    self.assertFalse(any(isinstance(command, list) and command[:2] == ["systemctl", "restart"] for command in commands))
