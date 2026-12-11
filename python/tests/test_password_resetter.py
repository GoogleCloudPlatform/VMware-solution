"""Unit tests for vcf_deployer/password_resetter.py module."""

import base64
import struct
import unittest
from unittest import mock

import constants
import models
from vcf_deployer import password_resetter


def _make_details(
    short_name: str = "esxi-1",
    primary_ip: str = "10.0.0.1",
    boot_image_name: str = "esxi-9-1-2-25946735-v20261208",
    project: str = "test-proj",
    zone: str = "us-east4-b",
) -> models.GCEInstanceDetails:
  return models.GCEInstanceDetails(
      instance_resource_string=(
          f"projects/{project}/zones/{zone}/instances/{short_name}"
      ),
      short_name=short_name,
      project=project,
      zone=zone,
      primary_ip=primary_ip,
      boot_image_name=boot_image_name,
      subnetworks=[],
      tags=[],
      tags_fingerprint="",
  )


class TestPasswordResetter(unittest.TestCase):
  """Tests for Phase 2 PasswordResetter inventory root password rotation."""

  def setUp(self):
    super().setUp()
    self.mock_gcp = mock.MagicMock()
    self.pwd_resetter = password_resetter.PasswordResetter(gcp=self.mock_gcp)

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_reset_password_already_set_returns_early(
      self, mock_esxi_client_cls
  ):
    """Verifies that if new password authentication succeeds, reset is skipped."""
    mock_client_inst = mock.MagicMock()
    mock_esxi_client_cls.return_value = mock_client_inst
    mock_si = mock.MagicMock()
    mock_client_inst.connect_pyvmomi.return_value = mock_si

    self.pwd_resetter.reset_password(
        "10.0.0.5", "Google1!Google1!", "NewRootP@ssword123!"
    )

    mock_esxi_client_cls.assert_called_once_with(
        host_ip="10.0.0.5", user="root", password="NewRootP@ssword123!"
    )
    mock_client_inst.disconnect.assert_called_once()

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  @mock.patch("vcf_deployer.password_resetter.vim")
  def test_reset_password_rotation_when_new_password_fails(
      self, mock_vim, mock_esxi_client_cls
  ):
    """Verifies fallback to old password and UpdateUser when new password login fails."""
    mock_client_new = mock.MagicMock()
    mock_client_new.connect_pyvmomi.side_effect = models.NonRetryableError(
        "Auth failure: Invalid credentials"
    )

    mock_client_old = mock.MagicMock()
    mock_si = mock.MagicMock()
    mock_client_old.connect_pyvmomi.return_value = mock_si
    mock_account_mgr = mock.MagicMock()
    mock_si.content.accountManager = mock_account_mgr

    mock_user_spec = mock.MagicMock()
    mock_vim.host.HostAccountSpec.return_value = mock_user_spec

    mock_esxi_client_cls.side_effect = [mock_client_new, mock_client_old]

    self.pwd_resetter.reset_password(
        "10.0.0.5", "Google1!Google1!", "NewRootP@ssword123!"
    )

    self.assertEqual(mock_esxi_client_cls.call_count, 2)
    mock_esxi_client_cls.assert_has_calls([
        mock.call(
            host_ip="10.0.0.5", user="root", password="NewRootP@ssword123!"
        ),
        mock.call(
            host_ip="10.0.0.5", user="root", password="Google1!Google1!"
        ),
    ])
    mock_account_mgr.UpdateUser.assert_called_once_with(mock_user_spec)
    self.assertEqual(mock_user_spec.id, "root")
    self.assertEqual(mock_user_spec.password, "NewRootP@ssword123!")
    mock_client_new.disconnect.assert_called_once()
    mock_client_old.disconnect.assert_called_once()

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_reset_password_connection_error_raises_deployer_error(
      self, mock_esxi_client_cls
  ):
    """Verifies DeployerError on connection or password update failure with old password."""
    mock_client_inst = mock.MagicMock()
    mock_esxi_client_cls.return_value = mock_client_inst
    mock_client_inst.connect_pyvmomi.side_effect = Exception(
        "Auth failure: Invalid credentials"
    )

    with self.assertRaises(models.DeployerError) as ctx:
      self.pwd_resetter.reset_password(
          "10.0.0.5", "Google1!Google1!", "NewRootP@ssword123!"
      )
    self.assertIn(
        "Failed to reset root password on host '10.0.0.5'", str(ctx.exception)
    )
    self.assertEqual(mock_client_inst.disconnect.call_count, 2)

  def test_requires_ssh_key_bootstrap_version_detection(self):
    """Verifies 9.1.2+ images use SSH key bootstrap and < 9.1.2 stay on legacy flow."""
    self.assertFalse(
        self.pwd_resetter._requires_ssh_key_bootstrap(
            "esxi-9-1-1-25782009-v20261020"
        )
    )
    self.assertFalse(
        self.pwd_resetter._requires_ssh_key_bootstrap("esxi-9-1-0-25000000")
    )
    with self.assertRaises(models.ValidationError):
      self.pwd_resetter._requires_ssh_key_bootstrap("")
    self.assertTrue(
        self.pwd_resetter._requires_ssh_key_bootstrap(
            "esxi-9-1-2-25946735-v20261208-rootlock-t2"
        )
    )
    self.assertTrue(
        self.pwd_resetter._requires_ssh_key_bootstrap(
            "vmware-esxi-9-1-3-26000000-v20270101"
        )
    )
    self.assertTrue(
        self.pwd_resetter._requires_ssh_key_bootstrap("esxi-9-2-0-27000000")
    )

  def test_generate_ephemeral_ssh_key_matches_host_contract(self):
    """Verifies generated key matches smve_startup FIPS ECDSA wire contract."""
    if not password_resetter.paramiko:
      self.skipTest("paramiko not installed")
    pkey, pub_line = self.pwd_resetter._generate_ephemeral_ssh_key()
    self.assertIsNotNone(pkey)
    self.assertRegex(
        pub_line, r"^ecdsa-sha2-nistp256 [A-Za-z0-9+/]+={0,2}$"
    )
    key_type, key_b64 = pub_line.split(" ")
    blob = base64.b64decode(key_b64, validate=True)
    self.assertEqual(base64.b64encode(blob).decode("ascii"), key_b64)
    # Verify wire blob contains exactly [key_type, 'nistp256', 65-byte uncompressed point]
    fields = []
    pos = 0
    while pos < len(blob):
      size = struct.unpack(">I", blob[pos : pos + 4])[0]
      fields.append(blob[pos + 4 : pos + 4 + size])
      pos += 4 + size
    self.assertEqual(len(fields), 3)
    self.assertEqual(fields[0], key_type.encode("ascii"))
    self.assertEqual(fields[1], b"nistp256")
    self.assertEqual(len(fields[2]), 65)
    self.assertEqual(fields[2][0], 4)

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_skips_when_already_set_and_cleans_residual_metadata(
      self, mock_esxi_client_cls
  ):
    """Verifies 9.1.2+ host already using new_password skips SSH and clears residual metadata."""
    mock_client = mock.MagicMock()
    mock_client.connect_pyvmomi.return_value = mock.MagicMock()
    mock_esxi_client_cls.return_value = mock_client

    details = _make_details()
    self.pwd_resetter.bootstrap_root_password(details, "NewRootP@ssword123!")

    self.mock_gcp.set_instance_metadata_item.assert_not_called()
    self.mock_gcp.remove_instance_metadata_item.assert_called_once_with(
        project="test-proj",
        zone="us-east4-b",
        instance_name="esxi-1",
        key=constants.PasswordResetDefaults.BOOTSTRAP_SSH_KEY_METADATA_ATTR,
    )
    mock_client.disconnect.assert_called_once()

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_rejects_embedded_newline(
      self, mock_esxi_client_cls
  ):
    """Verifies passwords containing newlines/control chars fail before touching metadata."""
    mock_client = mock.MagicMock()
    mock_client.connect_pyvmomi.side_effect = models.NonRetryableError("locked")
    mock_esxi_client_cls.return_value = mock_client

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(
          _make_details(), "BadP@ss1!\nBadP@ss1!"
      )
    self.assertIn("control characters or newlines", str(ctx.exception))
    self.assertNotIn("BadP@ss1!", str(ctx.exception))
    self.mock_gcp.set_instance_metadata_item.assert_not_called()

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_without_gcp_client_raises_non_retryable(
      self, mock_esxi_client_cls
  ):
    """Verifies NonRetryableError when GCPClient was not provided for 9.1.2+ host."""
    mock_client = mock.MagicMock()
    mock_client.connect_pyvmomi.side_effect = models.NonRetryableError("auth")
    mock_esxi_client_cls.return_value = mock_client

    resetter_no_gcp = password_resetter.PasswordResetter()
    with self.assertRaises(models.NonRetryableError) as ctx:
      resetter_no_gcp.bootstrap_root_password(
          _make_details(), "NewRootP@ssword123!"
      )
    self.assertIn("GCPClient is required", str(ctx.exception))

  @mock.patch("time.sleep")
  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_full_flow_success(
      self, mock_esxi_client_cls, mock_gen_key, mock_sleep
  ):
    """Verifies full 9.1.2+ SSH key bootstrap sequence, stdin passwd, finish, and cleanup."""
    fake_pkey = mock.MagicMock()
    fake_pub = "ecdsa-sha2-nistp256 AAAAtestkey"
    mock_gen_key.return_value = (fake_pkey, fake_pub)

    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    mock_ssh_session = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.side_effect = [
        models.RetryableError("key not installed yet"),
        mock_ssh_session,
    ]
    mock_ssh_client.run_command_on_ssh_session.side_effect = [
        (0, "Password changed.\n", ""),
        (0, "finish-root-bootstrap: done: one-time key removed.\n", ""),
    ]
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]

    details = _make_details()
    new_pw = "NewRootP@ssword123!"
    self.pwd_resetter.bootstrap_root_password(
        details, new_pw, poll_interval_seconds=1, poll_timeout_seconds=30
    )

    self.mock_gcp.set_instance_metadata_item.assert_called_once_with(
        project="test-proj",
        zone="us-east4-b",
        instance_name="esxi-1",
        key=constants.PasswordResetDefaults.BOOTSTRAP_SSH_KEY_METADATA_ATTR,
        value=fake_pub,
    )
    self.assertEqual(mock_ssh_client.connect_ssh_with_key.call_count, 2)
    mock_sleep.assert_called_once()

    cmd_calls = mock_ssh_client.run_command_on_ssh_session.call_args_list
    self.assertEqual(len(cmd_calls), 2)
    # Step 4: passwd root via stdin only (password never on command line)
    self.assertEqual(cmd_calls[0].args[1], "passwd root")
    self.assertNotIn(new_pw, cmd_calls[0].args[1])
    self.assertEqual(
        cmd_calls[0].kwargs["stdin_data"], f"{new_pw}\n{new_pw}\n"
    )
    # Step 5: finish-root-bootstrap (SSH password login stays disabled)
    self.assertEqual(
        cmd_calls[1].args[1],
        constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_COMMAND,
    )

    mock_ssh_session.close.assert_called_once()
    self.mock_gcp.remove_instance_metadata_item.assert_called_once_with(
        project="test-proj",
        zone="us-east4-b",
        instance_name="esxi-1",
        key=constants.PasswordResetDefaults.BOOTSTRAP_SSH_KEY_METADATA_ATTR,
    )

  @mock.patch("time.sleep")
  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_finish_retries_on_exit_5_and_6(
      self, mock_esxi_client_cls, mock_gen_key, mock_sleep
  ):
    """Verifies finish-root-bootstrap retries on exit codes 5 and 6 until exit 0."""
    fake_pkey = mock.MagicMock()
    mock_gen_key.return_value = (fake_pkey, "ecdsa-sha2-nistp256 AAAAtest")

    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    mock_ssh_session = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.return_value = mock_ssh_session
    mock_ssh_client.run_command_on_ssh_session.side_effect = [
        (0, "", ""),  # passwd root
        (5, "finish-root-bootstrap: FAILED: key still present", ""),
        (6, "finish-root-bootstrap: FAILED: state.tgz not rewritten", ""),
        (0, "finish-root-bootstrap: done", ""),
    ]
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]

    self.pwd_resetter.bootstrap_root_password(
        _make_details(), "NewRootP@ssword123!"
    )

    self.assertEqual(mock_ssh_client.run_command_on_ssh_session.call_count, 4)
    self.assertEqual(mock_sleep.call_count, 2)
    self.mock_gcp.remove_instance_metadata_item.assert_called_once()

  @mock.patch("time.sleep")
  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_finish_reconnects_with_pinned_host_key(
      self, mock_esxi_client_cls, mock_gen_key, mock_sleep
  ):
    """Verifies finish-root-bootstrap reconnects with same in-memory key and pinned host key."""
    fake_pkey = mock.MagicMock()
    mock_gen_key.return_value = (fake_pkey, "ecdsa-sha2-nistp256 AAAAtest")

    pinned_host_key = mock.MagicMock()
    pinned_host_key.get_name.return_value = "ecdsa-sha2-nistp256"
    pinned_host_key.asbytes.return_value = b"host-key-bytes"

    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    ssh_session_1 = mock.MagicMock()
    ssh_session_1.get_transport.return_value.get_remote_server_key.return_value = (
        pinned_host_key
    )
    ssh_session_2 = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.side_effect = [
        ssh_session_1,
        ssh_session_2,
    ]
    mock_ssh_client.run_command_on_ssh_session.side_effect = [
        (0, "", ""),  # passwd root
        models.RetryableError("SSH channel closed"),
        (0, "finish-root-bootstrap: done", ""),
    ]
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]

    self.pwd_resetter.bootstrap_root_password(
        _make_details(), "NewRootP@ssword123!"
    )

    self.assertEqual(mock_ssh_client.connect_ssh_with_key.call_count, 2)
    for call in mock_ssh_client.connect_ssh_with_key.call_args_list:
      self.assertIs(call.kwargs["pkey"], fake_pkey)
    self.assertIs(
        mock_ssh_client.connect_ssh_with_key.call_args_list[1].kwargs[
            "expected_host_key"
        ],
        pinned_host_key,
    )
    ssh_session_1.close.assert_called_once()
    ssh_session_2.close.assert_called_once()
    mock_sleep.assert_called_once()
    self.mock_gcp.remove_instance_metadata_item.assert_called_once()

  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_finish_exit_3_and_4_fail_and_clean_metadata(
      self, mock_esxi_client_cls, mock_gen_key
  ):
    """Verifies exit codes 3 (locked) and 4 (unreadable) raise NonRetryableError and remove metadata."""
    for exit_code, expected_msg in [
        (3, "root is still locked (exit 3)"),
        (4, "could not read root state (exit 4)"),
    ]:
      self.mock_gcp.reset_mock()
      mock_gen_key.return_value = (
          mock.MagicMock(),
          "ecdsa-sha2-nistp256 AAAAtest",
      )
      mock_pyvmomi_client = mock.MagicMock()
      mock_pyvmomi_client.connect_pyvmomi.side_effect = (
          models.NonRetryableError("locked")
      )
      mock_ssh_client = mock.MagicMock()
      mock_ssh_session = mock.MagicMock()
      mock_ssh_client.connect_ssh_with_key.return_value = mock_ssh_session
      mock_ssh_client.run_command_on_ssh_session.side_effect = [
          (0, "", ""),
          (exit_code, f"finish-root-bootstrap: error {exit_code}", ""),
      ]
      mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]

      with self.assertRaises(models.NonRetryableError) as ctx:
        self.pwd_resetter.bootstrap_root_password(
            _make_details(), "NewRootP@ssword123!"
        )
      self.assertIn(expected_msg, str(ctx.exception))
      self.mock_gcp.remove_instance_metadata_item.assert_called_once()

  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_metadata_timeout_raises_non_retryable_and_cleans_up(
      self, mock_esxi_client_cls, mock_gen_key
  ):
    """Verifies set_instance_metadata_item timeout becomes NonRetryableError and attempts cleanup."""
    mock_gen_key.return_value = (
        mock.MagicMock(),
        "ecdsa-sha2-nistp256 AAAAtest",
    )
    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock.MagicMock()]
    self.mock_gcp.set_instance_metadata_item.side_effect = (
        models.RetryableError("operation timed out")
    )

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(
          _make_details(), "NewRootP@ssword123!"
      )
    self.assertIn("Failed to set instance metadata attribute", str(ctx.exception))
    self.mock_gcp.remove_instance_metadata_item.assert_called_once()

  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_passwd_failure_redacts_echoed_secret(
      self, mock_esxi_client_cls, mock_gen_key
  ):
    """Verifies passwd failure raises NonRetryableError, redacts secret, and removes metadata."""
    mock_gen_key.return_value = (
        mock.MagicMock(),
        "ecdsa-sha2-nistp256 AAAAtest",
    )
    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.return_value = mock.MagicMock()
    secret = "SuperSecretRootP@ss99!"
    mock_ssh_client.run_command_on_ssh_session.return_value = (
        1,
        "",
        f"passwd: rejected {secret} by PAM",
    )
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(_make_details(), secret)
    self.assertIn("via passwd (exit 1)", str(ctx.exception))
    self.assertNotIn(secret, str(ctx.exception))
    self.assertIn("[REDACTED]", str(ctx.exception))
    self.mock_gcp.remove_instance_metadata_item.assert_called_once()

  @mock.patch("time.sleep")
  @mock.patch("time.monotonic")
  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_poll_timeout_raises_non_retryable_and_cleans_metadata(
      self, mock_esxi_client_cls, mock_gen_key, mock_monotonic, mock_sleep
  ):
    """Verifies SSH poll timeout raises NonRetryableError (avoiding second keypair) and cleans metadata."""
    mock_gen_key.return_value = (
        mock.MagicMock(),
        "ecdsa-sha2-nistp256 AAAAtest",
    )
    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.side_effect = models.RetryableError(
        "auth refused"
    )
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]
    mock_monotonic.side_effect = [0.0, 5.0, 11.0]

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(
          _make_details(),
          "NewRootP@ssword123!",
          poll_interval_seconds=5,
          poll_timeout_seconds=10,
      )
    self.assertIn("Timed out after 10s", str(ctx.exception))
    self.assertIn("must be recreated", str(ctx.exception))
    mock_sleep.assert_called_once_with(5.0)
    self.mock_gcp.remove_instance_metadata_item.assert_called_once()

  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_metadata_cleanup_error_does_not_mask_bootstrap_failure(
      self, mock_esxi_client_cls, mock_gen_key
  ):
    """Verifies metadata removal error does not mask the primary bootstrap exception."""
    mock_gen_key.return_value = (
        mock.MagicMock(),
        "ecdsa-sha2-nistp256 AAAAtest",
    )
    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.return_value = mock.MagicMock()
    mock_ssh_client.run_command_on_ssh_session.return_value = (
        1,
        "",
        "passwd failed",
    )
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]
    self.mock_gcp.remove_instance_metadata_item.side_effect = (
        models.RetryableError("GCE API down")
    )

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(
          _make_details(), "NewRootP@ssword123!"
      )
    self.assertIn("via passwd (exit 1)", str(ctx.exception))

  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_metadata_cleanup_error_after_success_raises_non_retryable(
      self, mock_esxi_client_cls, mock_gen_key
  ):
    """Verifies metadata removal failure after bootstrap success raises NonRetryableError."""
    mock_gen_key.return_value = (
        mock.MagicMock(),
        "ecdsa-sha2-nistp256 AAAAtest",
    )
    mock_pyvmomi_client = mock.MagicMock()
    mock_pyvmomi_client.connect_pyvmomi.side_effect = models.NonRetryableError(
        "locked"
    )
    mock_ssh_client = mock.MagicMock()
    mock_ssh_client.connect_ssh_with_key.return_value = mock.MagicMock()
    mock_ssh_client.run_command_on_ssh_session.return_value = (0, "ok", "")
    mock_esxi_client_cls.side_effect = [mock_pyvmomi_client, mock_ssh_client]
    self.mock_gcp.remove_instance_metadata_item.side_effect = (
        models.RetryableError("GCE API down")
    )

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(
          _make_details(), "NewRootP@ssword123!"
      )
    self.assertIn("failed to remove instance metadata", str(ctx.exception))

  def test_reset_esxi_inventory_passwords_empty_context(self):
    """Verifies skipping password reset gracefully when ValidationContext has no hosts."""
    ctx = models.ValidationContext(
        esxi_nodes={},
        new_esxi_root_password="NewP@ssword123!",
    )
    # Should not raise exception
    self.pwd_resetter.reset_esxi_inventory_passwords(ctx)

  @mock.patch.object(password_resetter.PasswordResetter, "reset_password")
  def test_reset_esxi_inventory_passwords_parallel_batches(
      self, mock_reset_single
  ):
    """Verifies parallel batch execution across legacy ESXi inventory hosts."""
    details_1 = _make_details(
        short_name="esxi-1",
        primary_ip="10.0.0.1",
        boot_image_name="esxi-5-1-1-12345",
    )
    details_2 = _make_details(
        short_name="esxi-2",
        primary_ip="10.0.0.2",
        boot_image_name="esxi-9-1-1-25782009",
    )
    ctx = models.ValidationContext(
        esxi_nodes={"esxi-1": details_1, "esxi-2": details_2},
        new_esxi_root_password="NewRootP@ss123!",
    )

    self.pwd_resetter.reset_esxi_inventory_passwords(ctx, batch_size=2)

    self.assertEqual(mock_reset_single.call_count, 2)
    mock_reset_single.assert_has_calls(
        [
            mock.call("10.0.0.1", "google1!", "NewRootP@ss123!"),
            mock.call("10.0.0.2", "google1!", "NewRootP@ss123!"),
        ],
        any_order=True,
    )

  @mock.patch.object(
      password_resetter.PasswordResetter, "bootstrap_root_password"
  )
  @mock.patch.object(password_resetter.PasswordResetter, "reset_password")
  def test_reset_esxi_inventory_passwords_dispatches_mixed_911_and_912(
      self, mock_reset_legacy, mock_bootstrap
  ):
    """Verifies mixed 9.1.1 and 9.1.2 inventory routes each host to the right flow."""
    details_911 = _make_details(
        short_name="esxi-911",
        primary_ip="10.0.0.1",
        boot_image_name="esxi-9-1-1-25782009-v20261020",
    )
    details_912 = _make_details(
        short_name="esxi-912",
        primary_ip="10.0.0.2",
        boot_image_name="esxi-9-1-2-25946735-v20261208-rootlock-t2",
    )
    ctx = models.ValidationContext(
        esxi_nodes={"esxi-911": details_911, "esxi-912": details_912},
        new_esxi_root_password="NewRootP@ss123!",
    )

    self.pwd_resetter.reset_esxi_inventory_passwords(ctx, batch_size=2)

    mock_reset_legacy.assert_called_once_with(
        "10.0.0.1", "google1!", "NewRootP@ss123!"
    )
    mock_bootstrap.assert_called_once_with(
        details=details_912, new_password="NewRootP@ss123!"
    )

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_root_password_propagates_retryable_pyvmomi_error(
      self, mock_esxi_client_cls
  ):
    """Verifies transient port 443 errors propagate RetryableError before touching metadata."""
    mock_client = mock.MagicMock()
    mock_client.connect_pyvmomi.side_effect = models.RetryableError(
        "Failed to connect to ESXi pyVmomi API: 503 Service Unavailable"
    )
    mock_esxi_client_cls.return_value = mock_client

    with self.assertRaises(models.RetryableError) as ctx:
      self.pwd_resetter.bootstrap_root_password(
          _make_details(), "NewRootP@ssword123!"
      )
    self.assertIn("503 Service Unavailable", str(ctx.exception))
    self.mock_gcp.set_instance_metadata_item.assert_not_called()
    self.mock_gcp.remove_instance_metadata_item.assert_not_called()
    mock_client.disconnect.assert_called_once()

  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_reset_password_propagates_retryable_pyvmomi_error(
      self, mock_esxi_client_cls
  ):
    """Verifies legacy reset_password propagates RetryableError on transient port 443 blip."""
    mock_client = mock.MagicMock()
    mock_client.connect_pyvmomi.side_effect = models.RetryableError(
        "Socket timed out"
    )
    mock_esxi_client_cls.return_value = mock_client

    with self.assertRaises(models.RetryableError):
      self.pwd_resetter.reset_password(
          "10.0.0.5", "google1!", "NewRootP@ssword123!"
      )
    self.assertEqual(mock_esxi_client_cls.call_count, 1)
    mock_client.disconnect.assert_called_once()

  @mock.patch("time.sleep")
  @mock.patch.object(
      password_resetter.PasswordResetter, "_generate_ephemeral_ssh_key"
  )
  @mock.patch("vcf_deployer.password_resetter.esxi_client_mod.ESXiClient")
  def test_bootstrap_finish_failures_warn_password_changed_and_rerun_skips_cleanup(
      self, mock_esxi_client_cls, mock_gen_key, _mock_sleep
  ):
    """Verifies post-passwd finish-root-bootstrap failures explicitly warn about partial state."""
    max_attempts = (
        constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_MAX_ATTEMPTS
    )
    scenarios = [
        (
            "transport_exhausted",
            [(0, "", "")] + [models.RetryableError("drop")] * max_attempts,
            None,
        ),
        (
            "exit_4",
            [(0, "", ""), (4, "cannot read state", "")],
            None,
        ),
        (
            "exit_5_exhausted",
            [(0, "", "")] + [(5, "key still present", "")] * max_attempts,
            None,
        ),
        (
            "unexpected_exit",
            [(0, "", ""), (9, "unexpected error", "")],
            None,
        ),
        (
            "reconnect_non_retryable",
            [(0, "", ""), models.RetryableError("drop")],
            [mock.MagicMock(), models.NonRetryableError("host key mismatch")],
        ),
    ]
    for label, run_effects, connect_effects in scenarios:
      with self.subTest(scenario=label):
        self.mock_gcp.reset_mock()
        mock_gen_key.return_value = (
            mock.MagicMock(),
            "ecdsa-sha2-nistp256 AAAAtest",
        )
        mock_pyvmomi_client = mock.MagicMock()
        mock_pyvmomi_client.connect_pyvmomi.side_effect = (
            models.NonRetryableError("locked")
        )
        mock_ssh_client = mock.MagicMock()
        if connect_effects is not None:
          mock_ssh_client.connect_ssh_with_key.side_effect = connect_effects
        else:
          mock_ssh_client.connect_ssh_with_key.return_value = mock.MagicMock()
        mock_ssh_client.run_command_on_ssh_session.side_effect = run_effects
        mock_esxi_client_cls.side_effect = [
            mock_pyvmomi_client,
            mock_ssh_client,
        ]

        with self.assertRaises(models.NonRetryableError) as ctx:
          self.pwd_resetter.bootstrap_root_password(
              _make_details(), "NewRootP@ssword123!"
          )
        err_msg = str(ctx.exception)
        self.assertIn("Root's password was already changed", err_msg)
        self.assertIn("re-running vcf_deployer will NOT finish cleanup", err_msg)
        self.assertIn("/etc/ssh/keys-root/authorized_keys", err_msg)
        self.assertIn("/altbootbank/state.tgz", err_msg)
        self.mock_gcp.remove_instance_metadata_item.assert_called_once()


if __name__ == "__main__":
  unittest.main()
