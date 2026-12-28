"""Bounded, read-only API retry and safe attempt diagnostics."""
import importlib.machinery
import importlib.util
import json
import io
import ssl
from pathlib import Path
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError, URLError


def load_reconciler():
  loader = importlib.machinery.SourceFileLoader("addon_api_retry", str(Path(__file__).parents[1] / "att-ipv6"))
  spec = importlib.util.spec_from_loader(loader.name, loader)
  module = importlib.util.module_from_spec(spec)
  loader.exec_module(module)
  return module


class ApiRetryTests(unittest.TestCase):
  def test_diagnostics_distinguish_retry_recovery_and_do_not_expose_secrets(self):
    module = load_reconciler()
    response = Mock()
    response.read.return_value = b'{"data": []}'
    opener = Mock(side_effect=[TimeoutError("private-server fixture-key"), response])
    records = []
    clock = iter([0, 5, 5.5, 5.7])
    api = module.ApiClient("fixture-key", opener=opener, sleep=lambda _: None,
                           now=lambda: next(clock), diagnostic=records.append)
    assert api.request("GET", "sites/private-site/networks/private-network") == {"data": []}
    assert [r["outcome"] for r in records] == ["timeout", "ok"]
    assert records[0]["stage"] == "response"
    assert api.diagnostics["attempts"] == 2
    assert api.diagnostics["retries"] == 1
    assert api.diagnostics["last_failure"]["outcome"] == "timeout"
    assert api.diagnostics["last_attempt"]["outcome"] == "ok"
    assert "fixture-key" not in json.dumps(records)
    assert "private-" not in json.dumps(records)

  def test_diagnostics_identify_response_body_timeout(self):
    module = load_reconciler()
    response = Mock()
    response.read.side_effect = TimeoutError("private details")
    records = []
    api = module.ApiClient("fixture-key", opener=lambda *a, **kw: response,
                           sleep=lambda _: None, diagnostic=records.append)
    with self.assertRaises(module.ReconcileError):
      api.request("GET", "sites")
    assert len(records) == 2
    assert all(r["stage"] == "body" and r["outcome"] == "timeout" for r in records)

  def test_transient_get_failure_retries_once(self):
    module = load_reconciler()
    for failure in (HTTPError("https://example.invalid", 502, "bad gateway", {}, io.BytesIO()),
                    URLError(TimeoutError("timed out")), TimeoutError("timed out")):
      with self.subTest(failure=type(failure).__name__):
        response = Mock()
        response.read.return_value = b'{"data": []}'
        opener = Mock(side_effect=[failure, response])
        sleep = Mock()
        api = module.ApiClient("fixture-key", opener=opener, sleep=sleep)
        assert api.request("GET", "sites") == {"data": []}
        assert opener.call_count == 2
        assert sum(call.kwargs["timeout"] for call in opener.call_args_list) <= 10
        sleep.assert_called_once_with(0.5)

  def test_retry_budget_and_permanent_errors(self):
    module = load_reconciler()
    for method, code, expected_calls in (("GET", 503, 2), ("GET", 401, 1),
                                         ("GET", 404, 1), ("PUT", 502, 1)):
      with self.subTest(method=method, code=code):
        opener = Mock(side_effect=HTTPError("https://example.invalid", code, "failure", {}, io.BytesIO()))
        api = module.ApiClient("fixture-key", opener=opener, sleep=lambda _: None)
        with self.assertRaisesRegex(module.ReconcileError, "HTTP " + str(code)):
          api.request(method, "sites")
        assert opener.call_count == expected_calls
        if method == "PUT":
          assert opener.call_args.kwargs["timeout"] == 15

  def test_invalid_json_and_certificate_errors_are_not_retried(self):
    module = load_reconciler()
    response = Mock()
    response.read.return_value = b'not json'
    for outcome in (response, URLError(ssl.SSLCertVerificationError("untrusted"))):
      with self.subTest(outcome=type(outcome).__name__):
        opener = Mock(side_effect=[outcome])
        api = module.ApiClient("fixture-key", opener=opener, sleep=lambda _: None)
        with self.assertRaises(module.ReconcileError):
          api.request("GET", "sites")
        assert opener.call_count == 1

  def test_response_read_timeout_can_recover_on_the_retry(self):
    module = load_reconciler()
    first, second = Mock(), Mock()
    first.read.side_effect = TimeoutError("read timed out")
    second.read.return_value = b'{"data": []}'
    opener = Mock(side_effect=[first, second])
    api = module.ApiClient("fixture-key", opener=opener, sleep=lambda _: None)
    assert api.request("GET", "sites") == {"data": []}
    assert opener.call_count == 2


class WriteSafetyTests(unittest.TestCase):
  def test_write_body_timeouts_never_replay_the_request(self):
    module = load_reconciler()
    for method in ("PUT", "POST", "PATCH", "DELETE"):
      with self.subTest(method=method):
        response = Mock()
        response.read.side_effect = TimeoutError("response interrupted")
        opener = Mock(return_value=response)
        sleep = Mock()
        client = module.ApiClient("fixture-key", opener=opener, sleep=sleep)
        with self.assertRaises(module.ReconcileError):
          client.request(method, "sites/example/networks/example", body={"example": True})
        self.assertEqual(opener.call_count, 1)
        sleep.assert_not_called()
        response.close.assert_called_once()
