"""Unit tests for vcf_deployer/vsan_setup.py module."""

import unittest
from unittest import mock

import constants
import models
from vcf_deployer import vsan_setup


class TestVSANManager(unittest.TestCase):
  """Tests for Phase 3b VSANManager ESA cluster initialization and disk claiming."""

  def setUp(self):
    super().setUp()
    self.mock_esxi = mock.MagicMock()
    self.vsan_mgr = vsan_setup.VSANManager(esxi=self.mock_esxi)

  def test_check_and_init_cluster_already_enabled(self):
    """Verifies skipping cluster init when vSAN is already enabled."""
    self.mock_esxi.execute_esxcli_soap.return_value = [
        {"Enabled": "true", "NodeUuid": "12345"}
    ]
    self.vsan_mgr._check_and_init_cluster()
    self.mock_esxi.execute_esxcli_soap.assert_called_once_with(
        ["vsan", "cluster", "get"]
    )

  def test_check_and_init_cluster_new_init_when_disabled(self):
    """Verifies initializing new vSAN ESA cluster when Enabled is false."""
    self.mock_esxi.execute_esxcli_soap.side_effect = [
        [{"Enabled": "false"}],
        [],
    ]
    self.vsan_mgr._check_and_init_cluster()
    self.assertEqual(self.mock_esxi.execute_esxcli_soap.call_count, 2)
    self.mock_esxi.execute_esxcli_soap.assert_has_calls([
        mock.call(["vsan", "cluster", "get"]),
        mock.call(["vsan", "cluster", "new", "-x", "true"]),
    ])

  def test_check_and_init_cluster_new_init_when_not_enabled_fault(self):
    """Verifies initializing new vSAN ESA cluster when cluster get faults as not enabled."""
    self.mock_esxi.execute_esxcli_soap.side_effect = [
        models.NonRetryableError("vSAN is not enabled on this host"),
        [],
    ]
    self.vsan_mgr._check_and_init_cluster()
    self.mock_esxi.execute_esxcli_soap.assert_has_calls([
        mock.call(["vsan", "cluster", "get"]),
        mock.call(["vsan", "cluster", "new", "-x", "true"]),
    ])

  def test_check_and_init_cluster_propagates_unexpected_fault(self):
    """Verifies unexpected SOAP faults during vsan cluster get are not swallowed."""
    self.mock_esxi.execute_esxcli_soap.side_effect = models.NonRetryableError(
        "Authentication failure"
    )
    with self.assertRaises(models.NonRetryableError):
      self.vsan_mgr._check_and_init_cluster()

  def test_query_storage_pool_disks_via_vsan_api(self):
    """Verifies /vsan SOAP disk eligibility query returns eligible and in-use lists."""
    self.mock_esxi.query_vsan_storage_pool_disks.return_value = (
        [
            "eui.0000000000000001",
            "eui.0000000000000002",
        ],
        ["eui.0000000000000003"],
    )
    eligible, in_use = self.vsan_mgr._query_storage_pool_disks()

    self.assertEqual(len(eligible), 2)
    self.assertEqual(len(in_use), 1)
    self.assertIn("eui.0000000000000001", eligible)
    self.assertIn("eui.0000000000000003", in_use)
    self.mock_esxi.execute_ssh_command.assert_not_called()

  def test_claim_disks_in_bulk(self):
    """Verifies bulk disk claiming via SOAP esxcli vsan storagepool add."""
    eligible_disks = [
        "naa.6000c290000000000000000000000001",
        "naa.6000c290000000000000000000000002",
    ]
    self.vsan_mgr._claim_disks_in_bulk(eligible_disks)
    self.mock_esxi.execute_esxcli_soap.assert_called_once_with([
        "vsan",
        "storagepool",
        "add",
        "-d",
        "naa.6000c290000000000000000000000001",
        "-d",
        "naa.6000c290000000000000000000000002",
    ])

  def test_setup_vsan_full_flow(self):
    """Verifies end-to-end setup_vsan flow over SOAP without any SSH calls."""
    self.mock_esxi.execute_esxcli_soap.return_value = [{"Enabled": "true"}]
    self.mock_esxi.query_vsan_storage_pool_disks.return_value = (
        ["eui.0000000000000001"],
        [],
    )

    self.vsan_mgr.setup_vsan()

    # Verify zero SSH calls were made
    self.mock_esxi.execute_ssh_command.assert_not_called()
    # Verify storagepool add was called via SOAP
    self.mock_esxi.execute_esxcli_soap.assert_any_call([
        "vsan",
        "storagepool",
        "add",
        "-d",
        "eui.0000000000000001",
    ])
    # Verify default policies were set (5 policy calls)
    policy_calls = [
        c
        for c in self.mock_esxi.execute_esxcli_soap.call_args_list
        if c[0][0] and c[0][0][0] == "vsan" and c[0][0][1] == "policy"
    ]
    self.assertEqual(
        len(policy_calls), len(constants.VSANConstants.DEFAULT_VSAN_POLICIES)
    )

  def test_setup_vsan_skips_claim_when_disks_already_in_use(self):
    """Verifies setup_vsan skips storagepool add when all disks are already in use."""
    self.mock_esxi.execute_esxcli_soap.return_value = [{"Enabled": "true"}]
    self.mock_esxi.query_vsan_storage_pool_disks.return_value = (
        [],
        ["eui.0000000000000001"],
    )

    self.vsan_mgr.setup_vsan()

    storagepool_calls = [
        c
        for c in self.mock_esxi.execute_esxcli_soap.call_args_list
        if c[0][0] and c[0][0][:2] == ["vsan", "storagepool"]
    ]
    self.assertEqual(len(storagepool_calls), 0)

  def test_setup_vsan_no_disks_found_raises_error(self):
    """Verifies NonRetryableError when no eligible or in-use disks exist."""
    self.mock_esxi.execute_esxcli_soap.return_value = [{"Enabled": "true"}]
    self.mock_esxi.query_vsan_storage_pool_disks.return_value = ([], [])

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.vsan_mgr.setup_vsan()
    self.assertIn(
        "No eligible or in-use disks found to add to Storage Pool",
        str(ctx.exception),
    )

  @mock.patch("time.sleep")
  def test_query_storage_pool_disks_waits_for_vsan_api_503_startup(
      self, mock_sleep
  ):
    """Verifies Step B polls past transient /vsan 503 while vsanmgmtd starts."""
    self.mock_esxi.query_vsan_storage_pool_disks.side_effect = [
        models.RetryableError("ESXi SOAP transient HTTP 503 on '/vsan'"),
        models.RetryableError("ESXi SOAP transient HTTP 503 on '/vsan'"),
        (["eui.0001"], []),
    ]
    self.mock_esxi.execute_esxcli_soap.return_value = []

    eligible, in_use = self.vsan_mgr._query_storage_pool_disks(
        ready_timeout_seconds=30, poll_interval_seconds=5
    )

    self.assertEqual(eligible, ["eui.0001"])
    self.assertEqual(in_use, [])
    self.assertEqual(self.mock_esxi.query_vsan_storage_pool_disks.call_count, 3)
    self.assertEqual(mock_sleep.call_count, 2)

  def test_query_storage_pool_disks_reconciles_stale_vsan_cache_with_storagepool_list(
      self,
  ):
    """Verifies already-mounted disks from storagepool list are moved out of eligible."""
    self.mock_esxi.query_vsan_storage_pool_disks.return_value = (
        ["eui.0001", "eui.0002"],
        [],
    )
    self.mock_esxi.execute_esxcli_soap.return_value = [
        {"Device": "eui.0001", "IsMounted": "true"},
    ]

    eligible, in_use = self.vsan_mgr._query_storage_pool_disks()

    self.assertEqual(eligible, ["eui.0002"])
    self.assertEqual(in_use, ["eui.0001"])


if __name__ == "__main__":
  unittest.main()
