"""Unit tests for clients/esxi_client.py module."""

import unittest
from unittest import mock

from clients import esxi_client
import constants
import models


class TestESXiClient(unittest.TestCase):
  """Tests for ESXiClient pyVmomi and SSH wrapper operations."""

  def setUp(self):
    super().setUp()
    self.client = esxi_client.ESXiClient(
        host_ip="10.0.0.5", user="root", password="DefaultSecret1!"
    )

  @mock.patch("clients.esxi_client.connect")
  def test_connect_pyvmomi_smart_connect_no_ssl_success(self, mock_connect):
    """Verifies pyVmomi connection using SmartConnectNoSSL."""
    mock_si = mock.MagicMock()
    mock_connect.SmartConnectNoSSL.return_value = mock_si

    si = self.client.connect_pyvmomi()
    self.assertEqual(si, mock_si)
    mock_connect.SmartConnectNoSSL.assert_called_once_with(
        host="10.0.0.5", user="root", pwd="DefaultSecret1!", port=443
    )

    # Calling again returns cached instance without re-connecting
    si_cached = self.client.connect_pyvmomi()
    self.assertEqual(si_cached, mock_si)
    self.assertEqual(mock_connect.SmartConnectNoSSL.call_count, 1)

  @mock.patch("clients.esxi_client.connect")
  @mock.patch("ssl._create_unverified_context")
  def test_connect_pyvmomi_fallback_smart_connect_success(
      self, mock_ssl_ctx, mock_connect
  ):
    """Verifies fallback to SmartConnect when SmartConnectNoSSL is missing."""
    del mock_connect.SmartConnectNoSSL  # Remove attribute to test fallback
    mock_si = mock.MagicMock()
    mock_connect.SmartConnect.return_value = mock_si
    fake_ctx = mock.MagicMock()
    mock_ssl_ctx.return_value = fake_ctx

    si = self.client.connect_pyvmomi()
    self.assertEqual(si, mock_si)
    mock_connect.SmartConnect.assert_called_once_with(
        host="10.0.0.5",
        user="root",
        pwd="DefaultSecret1!",
        port=443,
        sslContext=fake_ctx,
    )

  @mock.patch("clients.esxi_client.connect")
  def test_connect_pyvmomi_authentication_error_raises_non_retryable(
      self, mock_connect
  ):
    """Verifies NonRetryableError when ESXi authentication fails (401/Cannot authenticate)."""
    mock_connect.SmartConnectNoSSL.side_effect = Exception(
        "Cannot authenticate user root"
    )
    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.connect_pyvmomi()
    self.assertIn("Authentication failed on ESXi host", str(ctx.exception))

  @mock.patch("clients.esxi_client.connect")
  def test_connect_pyvmomi_fallback_on_auth_failure_success(
      self, mock_connect
  ):
    """Verifies fallback password authentication succeeds when primary password fails."""
    client = esxi_client.ESXiClient(
        host_ip="10.0.0.5",
        user="root",
        password="OldPassword1!",
        fallback_password="NewPassword1!",
    )
    mock_si = mock.MagicMock()
    mock_connect.SmartConnectNoSSL.side_effect = [
        Exception("Cannot authenticate user root"),
        mock_si,
    ]

    si = client.connect_pyvmomi()
    self.assertEqual(si, mock_si)
    self.assertEqual(client.password, "NewPassword1!")
    self.assertEqual(mock_connect.SmartConnectNoSSL.call_count, 2)
    mock_connect.SmartConnectNoSSL.assert_has_calls([
        mock.call(
            host="10.0.0.5", user="root", pwd="OldPassword1!", port=443
        ),
        mock.call(
            host="10.0.0.5", user="root", pwd="NewPassword1!", port=443
        ),
    ])

  @mock.patch("clients.esxi_client.connect")
  def test_connect_pyvmomi_fallback_on_auth_failure_both_fail(
      self, mock_connect
  ):
    """Verifies NonRetryableError when both primary and fallback passwords fail."""
    client = esxi_client.ESXiClient(
        host_ip="10.0.0.5",
        user="root",
        password="OldPassword1!",
        fallback_password="NewPassword1!",
    )
    mock_connect.SmartConnectNoSSL.side_effect = [
        Exception("Cannot authenticate user root"),
        Exception("401 Unauthorized"),
    ]

    with self.assertRaises(models.NonRetryableError) as ctx:
      client.connect_pyvmomi()
    self.assertIn("with both primary and fallback passwords", str(ctx.exception))

  @mock.patch("clients.esxi_client.connect")
  def test_connect_pyvmomi_network_error_raises_retryable(self, mock_connect):
    """Verifies RetryableError on transient socket connection error."""
    mock_connect.SmartConnectNoSSL.side_effect = TimeoutError(
        "Socket connection timed out"
    )
    with self.assertRaises(models.RetryableError) as ctx:
      self.client.connect_pyvmomi()
    self.assertIn("Failed to connect to ESXi pyVmomi API", str(ctx.exception))

  @mock.patch.object(esxi_client.ESXiClient, "execute_esxcli_soap")
  def test_execute_esxcli(self, mock_exec_soap):
    """Verifies execute_esxcli delegates to port 443 SOAP esxcli (no SSH)."""
    mock_exec_soap.return_value = [{"Enabled": "true"}]
    res = self.client.execute_esxcli(["vsan", "cluster", "get"])
    self.assertEqual(res, "Enabled: true")
    mock_exec_soap.assert_called_once_with(["vsan", "cluster", "get"])

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_success(self, mock_paramiko):
    """Verifies successful SSH command execution and output decoding."""
    mock_ssh = mock.MagicMock()
    mock_paramiko.SSHClient.return_value = mock_ssh
    mock_stdout = mock.MagicMock()
    mock_stderr = mock.MagicMock()
    mock_stdout.read.return_value = b"command output"
    mock_stderr.read.return_value = b""
    mock_stdout.channel.recv_exit_status.return_value = 0
    mock_ssh.exec_command.return_value = (None, mock_stdout, mock_stderr)

    out = self.client.execute_ssh_command("uname -a")
    self.assertEqual(out, "command output")
    mock_ssh.connect.assert_called_once_with(
        hostname="10.0.0.5",
        port=22,
        username="root",
        password="DefaultSecret1!",
        allow_agent=False,
        look_for_keys=False,
        timeout=constants.NetworkingDefaults.SSH_TIMEOUT_SECONDS,
    )
    mock_ssh.close.assert_called_once()

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_fallback_on_auth_failure_success(
      self, mock_paramiko
  ):
    """Verifies SSH fallback password authentication succeeds when primary fails."""
    client = esxi_client.ESXiClient(
        host_ip="10.0.0.5",
        user="root",
        password="OldPassword1!",
        fallback_password="NewPassword1!",
    )
    mock_ssh_1 = mock.MagicMock()
    mock_ssh_1.connect.side_effect = Exception("Authentication failed.")
    mock_ssh_2 = mock.MagicMock()
    mock_stdout = mock.MagicMock()
    mock_stderr = mock.MagicMock()
    mock_stdout.read.return_value = b"success"
    mock_stderr.read.return_value = b""
    mock_stdout.channel.recv_exit_status.return_value = 0
    mock_ssh_2.exec_command.return_value = (None, mock_stdout, mock_stderr)

    mock_paramiko.SSHClient.side_effect = [mock_ssh_1, mock_ssh_2]

    out = client.execute_ssh_command("uname -a")
    self.assertEqual(out, "success")
    self.assertEqual(client.password, "NewPassword1!")
    mock_ssh_1.connect.assert_called_once_with(
        hostname="10.0.0.5",
        port=22,
        username="root",
        password="OldPassword1!",
        allow_agent=False,
        look_for_keys=False,
        timeout=constants.NetworkingDefaults.SSH_TIMEOUT_SECONDS,
    )
    mock_ssh_2.connect.assert_called_once_with(
        hostname="10.0.0.5",
        port=22,
        username="root",
        password="NewPassword1!",
        allow_agent=False,
        look_for_keys=False,
        timeout=constants.NetworkingDefaults.SSH_TIMEOUT_SECONDS,
    )

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_fallback_on_auth_failure_both_fail(
      self, mock_paramiko
  ):
    """Verifies NonRetryableError when both primary and fallback SSH passwords fail."""
    client = esxi_client.ESXiClient(
        host_ip="10.0.0.5",
        user="root",
        password="OldPassword1!",
        fallback_password="NewPassword1!",
    )
    mock_ssh = mock.MagicMock()
    mock_ssh.connect.side_effect = Exception("Authentication failed.")
    mock_paramiko.SSHClient.return_value = mock_ssh

    with self.assertRaises(models.NonRetryableError) as ctx:
      client.execute_ssh_command("uname -a")
    self.assertIn("SSH authentication failed on ESXi host", str(ctx.exception))
    self.assertEqual(mock_ssh.close.call_count, 2)

  @mock.patch("clients.esxi_client.paramiko", None)
  def test_execute_ssh_command_missing_paramiko_raises_non_retryable(self):
    """Verifies NonRetryableError when paramiko library is missing."""
    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.execute_ssh_command("uname -a")
    self.assertIn("paramiko package is not installed", str(ctx.exception))

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_non_zero_exit_raises_non_retryable(
      self, mock_paramiko
  ):
    """Verifies NonRetryableError when command fails with non-zero exit status."""
    mock_ssh = mock.MagicMock()
    mock_paramiko.SSHClient.return_value = mock_ssh
    mock_stdout = mock.MagicMock()
    mock_stderr = mock.MagicMock()
    mock_stdout.read.return_value = b""
    mock_stderr.read.return_value = b"Command not found"
    mock_stdout.channel.recv_exit_status.return_value = 127
    mock_ssh.exec_command.return_value = (None, mock_stdout, mock_stderr)

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.execute_ssh_command("invalid_cmd")
    self.assertIn("failed with exit code 127", str(ctx.exception))

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_vsan_cluster_get_non_zero_allowed(
      self, mock_paramiko
  ):
    """Verifies non-zero exit code is allowed for 'vsan cluster get' when vSAN is disabled."""
    mock_ssh = mock.MagicMock()
    mock_paramiko.SSHClient.return_value = mock_ssh
    mock_stdout = mock.MagicMock()
    mock_stderr = mock.MagicMock()
    mock_stdout.read.return_value = b"VSAN is not enabled"
    mock_stderr.read.return_value = b""
    mock_stdout.channel.recv_exit_status.return_value = 1
    mock_ssh.exec_command.return_value = (None, mock_stdout, mock_stderr)

    out = self.client.execute_ssh_command("esxcli vsan cluster get")
    self.assertEqual(out, "VSAN is not enabled")

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_connection_error_raises_retryable(
      self, mock_paramiko
  ):
    """Verifies RetryableError on SSH socket failure or timeout."""
    mock_ssh = mock.MagicMock()
    mock_paramiko.SSHClient.return_value = mock_ssh
    mock_ssh.connect.side_effect = TimeoutError("SSH Connection timed out")

    with self.assertRaises(models.RetryableError) as ctx:
      self.client.execute_ssh_command("uname -a")
    self.assertIn("Failed to connect via SSH to ESXi host", str(ctx.exception))

  @mock.patch("clients.esxi_client.paramiko")
  def test_execute_ssh_command_execution_error_raises_retryable(
      self, mock_paramiko
  ):
    """Verifies RetryableError on SSH command execution timeout or failure."""
    mock_ssh = mock.MagicMock()
    mock_paramiko.SSHClient.return_value = mock_ssh
    mock_ssh.exec_command.side_effect = TimeoutError("Command timed out")

    with self.assertRaises(models.RetryableError) as ctx:
      self.client.execute_ssh_command("uname -a")
    self.assertIn("SSH execution failure on host", str(ctx.exception))

  @mock.patch("clients.esxi_client.vim")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_get_host_system_success(self, mock_connect, mock_vim):
    """Verifies retrieving HostSystem object reference."""
    mock_vim.HostSystem = "HostSystem"
    mock_si = mock.MagicMock()
    mock_connect.return_value = mock_si
    mock_host_sys = mock.MagicMock()
    mock_container = mock.MagicMock()
    mock_container.view = [mock_host_sys]
    mock_si.RetrieveContent.return_value.viewManager.CreateContainerView.return_value = (
        mock_container
    )

    host = self.client.get_host_system()
    self.assertEqual(host, mock_host_sys)
    mock_container.Destroy.assert_called_once()

    # Cached host system returned on subsequent call
    host_cached = self.client.get_host_system()
    self.assertEqual(host_cached, mock_host_sys)

  @mock.patch("clients.esxi_client.vim")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_get_host_system_empty_inventory_raises_non_retryable(
      self, mock_connect, mock_vim
  ):
    """Verifies NonRetryableError when no HostSystem exists in inventory."""
    mock_vim.HostSystem = "HostSystem"
    mock_si = mock.MagicMock()
    mock_connect.return_value = mock_si
    mock_container = mock.MagicMock()
    mock_container.view = []
    mock_si.RetrieveContent.return_value.viewManager.CreateContainerView.return_value = (
        mock_container
    )

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.get_host_system()
    self.assertIn("No HostSystem found in ESXi inventory", str(ctx.exception))
    mock_container.Destroy.assert_called_once()

  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  def test_get_network_system_success(self, mock_get_host):
    """Verifies retrieving HostNetworkSystem reference."""
    mock_host = mock.MagicMock()
    mock_net_sys = mock.MagicMock()
    mock_host.configManager.networkSystem = mock_net_sys
    mock_get_host.return_value = mock_host

    net_sys = self.client.get_network_system()
    self.assertEqual(net_sys, mock_net_sys)

  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  def test_get_network_system_missing_raises_non_retryable(self, mock_get_host):
    """Verifies NonRetryableError when networkSystem is None."""
    mock_host = mock.MagicMock()
    mock_host.configManager.networkSystem = None
    mock_get_host.return_value = mock_host

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.get_network_system()
    self.assertIn("HostNetworkSystem not accessible", str(ctx.exception))

  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  def test_get_account_manager_success(self, mock_get_host):
    """Verifies retrieving HostLocalAccountManager reference."""
    mock_host = mock.MagicMock()
    mock_account_mgr = mock.MagicMock()
    mock_host.configManager.accountManager = mock_account_mgr
    mock_get_host.return_value = mock_host

    account_mgr = self.client.get_account_manager()
    self.assertEqual(account_mgr, mock_account_mgr)

  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  def test_get_resource_pool_and_folder_success(
      self, mock_get_host, mock_connect
  ):
    """Verifies resolving resource pool and VM folder from rootFolder childEntity."""
    mock_host = mock.MagicMock()
    mock_pool = mock.MagicMock()
    mock_host.parent.resourcePool = mock_pool
    mock_get_host.return_value = mock_host

    mock_si = mock.MagicMock()
    mock_connect.return_value = mock_si
    mock_folder = mock.MagicMock()
    mock_child = mock.MagicMock()
    mock_child.vmFolder = mock_folder
    mock_si.RetrieveContent.return_value.rootFolder.childEntity = [mock_child]

    pool, folder = self.client.get_resource_pool_and_folder()
    self.assertEqual(pool, mock_pool)
    self.assertEqual(folder, mock_folder)

  @mock.patch("clients.esxi_client.connect")
  def test_disconnect_session(self, mock_connect):
    """Verifies clean session termination upon disconnect."""
    self.client._service_instance = mock.MagicMock()
    self.client.disconnect()
    mock_connect.Disconnect.assert_called_once()
    self.assertIsNone(self.client._service_instance)

  @mock.patch("clients.esxi_client.paramiko")
  def test_connect_ssh_with_key_success(self, mock_paramiko):
    """Verifies SSH public-key connection uses in-memory pkey without agent or disk keys."""
    mock_ssh = mock.MagicMock()
    mock_paramiko.SSHClient.return_value = mock_ssh
    fake_pkey = mock.MagicMock()

    conn = self.client.connect_ssh_with_key(pkey=fake_pkey, timeout_seconds=12)
    self.assertEqual(conn, mock_ssh)
    mock_ssh.connect.assert_called_once_with(
        hostname="10.0.0.5",
        port=22,
        username="root",
        pkey=fake_pkey,
        allow_agent=False,
        look_for_keys=False,
        timeout=12,
        banner_timeout=12,
        auth_timeout=12,
    )

  @mock.patch("clients.esxi_client.paramiko")
  def test_connect_ssh_with_key_auth_error_closes_and_raises_retryable(
      self, mock_paramiko
  ):
    """Verifies auth error during bootstrap polling closes client and raises RetryableError."""
    mock_ssh = mock.MagicMock()
    mock_ssh.connect.side_effect = Exception("Authentication failed.")
    mock_paramiko.SSHClient.return_value = mock_ssh

    with self.assertRaises(models.RetryableError) as ctx:
      self.client.connect_ssh_with_key(pkey=mock.MagicMock())
    self.assertIn("not yet accepted", str(ctx.exception))
    mock_ssh.close.assert_called_once()

  @mock.patch("clients.esxi_client.paramiko", None)
  def test_connect_ssh_with_key_missing_paramiko_raises_non_retryable(self):
    """Verifies NonRetryableError when paramiko is not installed."""
    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.connect_ssh_with_key(pkey=mock.MagicMock())
    self.assertIn("paramiko package is not installed", str(ctx.exception))

  def test_run_command_on_ssh_session_pipes_stdin_and_returns_exit_code(self):
    """Verifies running a command on an open SSH session writes stdin and shuts down write half."""
    mock_ssh = mock.MagicMock()
    mock_stdin = mock.MagicMock()
    mock_stdout = mock.MagicMock()
    mock_stderr = mock.MagicMock()
    mock_stdout.read.return_value = b"Password changed.\n"
    mock_stderr.read.return_value = b""
    mock_stdout.channel.recv_exit_status.return_value = 0
    mock_ssh.exec_command.return_value = (mock_stdin, mock_stdout, mock_stderr)

    rc, out, err = self.client.run_command_on_ssh_session(
        mock_ssh,
        "passwd root",
        stdin_data="SecretP@ss1!\nSecretP@ss1!\n",
        timeout_seconds=30,
    )

    self.assertEqual(rc, 0)
    self.assertEqual(out, "Password changed.\n")
    self.assertEqual(err, "")
    mock_ssh.exec_command.assert_called_once_with("passwd root", timeout=30)
    mock_stdin.write.assert_called_once_with("SecretP@ss1!\nSecretP@ss1!\n")
    mock_stdin.flush.assert_called_once()
    mock_stdin.channel.shutdown_write.assert_called_once()

  def test_run_command_on_ssh_session_error_never_leaks_stdin(self):
    """Verifies SSH session execution errors raise RetryableError without exposing stdin_data."""
    mock_ssh = mock.MagicMock()
    mock_ssh.exec_command.side_effect = TimeoutError("transport closed")

    with self.assertRaises(models.RetryableError) as ctx:
      self.client.run_command_on_ssh_session(
          mock_ssh,
          "passwd root",
          stdin_data="SuperSecretPassword123!\nSuperSecretPassword123!\n",
      )
    self.assertNotIn("SuperSecretPassword123!", str(ctx.exception))

  @mock.patch("clients.esxi_client.paramiko")
  def test_connect_ssh_with_key_pinned_host_key_mismatch_raises_non_retryable(
      self, mock_paramiko
  ):
    """Verifies mismatched SSH host key on reconnect raises NonRetryableError."""
    expected_key = mock.MagicMock()
    expected_key.get_name.return_value = "ecdsa-sha2-nistp256"
    expected_key.asbytes.return_value = b"host-key-1"

    other_key = mock.MagicMock()
    other_key.get_name.return_value = "ecdsa-sha2-nistp256"
    other_key.asbytes.return_value = b"host-key-2"

    captured_policy = {}
    mock_ssh = mock.MagicMock()

    def _capture_policy(policy):
      captured_policy["policy"] = policy

    def _connect_trigger_mismatch(**_kwargs):
      captured_policy["policy"].missing_host_key(mock_ssh, "10.0.0.5", other_key)

    mock_ssh.set_missing_host_key_policy.side_effect = _capture_policy
    mock_ssh.connect.side_effect = _connect_trigger_mismatch
    mock_paramiko.SSHClient.return_value = mock_ssh

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.connect_ssh_with_key(
          pkey=mock.MagicMock(), expected_host_key=expected_key
      )
    self.assertIn("SSH host key verification failed", str(ctx.exception))
    mock_ssh.close.assert_called_once()

  def test_run_command_on_ssh_session_channel_poll_caps_output(self):
    """Verifies concurrent channel polling caps stdout/stderr at max_output_bytes."""
    class _FakeChannel:
      def __init__(self):
        self._out = [b"ABCDEF", b"GHIJ"]
        self._err = [b"123456"]

      def recv_ready(self):
        return bool(self._out)

      def recv(self, _n):
        return self._out.pop(0)

      def recv_stderr_ready(self):
        return bool(self._err)

      def recv_stderr(self, _n):
        return self._err.pop(0)

      def exit_status_ready(self):
        return not self._out and not self._err

      def recv_exit_status(self):
        return 0

      def shutdown_write(self):
        pass

    chan = _FakeChannel()
    mock_ssh = mock.MagicMock()
    mock_stdin = mock.MagicMock()
    mock_stdin.channel = chan
    mock_stdout = mock.MagicMock()
    mock_stdout.channel = chan
    mock_stderr = mock.MagicMock()
    mock_ssh.exec_command.return_value = (mock_stdin, mock_stdout, mock_stderr)

    rc, out, err = self.client.run_command_on_ssh_session(
        mock_ssh,
        "noisy_cmd",
        max_output_bytes=5,
    )
    self.assertEqual(rc, 0)
    self.assertEqual(out, "ABCDE")
    self.assertEqual(err, "12345")

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_execute_esxcli_soap_storagepool_and_policy_xml_roundtrip(
      self, mock_connect, mock_get_host, mock_requests
  ):
    """Verifies ExecuteSoap resolves FetchCLIInfo flags, array args, and XML escaping."""
    from xml.etree import ElementTree  # pylint: disable=g-import-not-at-top

    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="abc123"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._moId = "ha-host"
    mock_host._stub.cookie = 'vmware_soap_session="abc123"'
    mock_get_host.return_value = mock_host

    def _resp(body_xml, status_code=200):
      r = mock.MagicMock()
      r.status_code = status_code
      r.text = (
          '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
          f"<soapenv:Body>{body_xml}</soapenv:Body></soapenv:Envelope>"
      )
      return r

    executer_resp = _resp(
        '<RetrieveManagedMethodExecuterResponse xmlns="urn:vim25">'
        '<returnval type="ReflectManagedMethodExecuter">'
        "ha-managed-method-executer</returnval>"
        "</RetrieveManagedMethodExecuterResponse>"
    )
    cliinfo_storagepool_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"><reflect:response>'
        "&lt;obj xmlns=&quot;urn:vim25&quot; xsi:type=&quot;VimCLIInfoInfo&quot;"
        " xmlns:xsi=&quot;http://www.w3.org/2001/XMLSchema-instance&quot;&gt;"
        "&lt;method&gt;&lt;name&gt;add&lt;/name&gt;"
        "&lt;param&gt;&lt;name&gt;disk&lt;/name&gt;"
        "&lt;aliases&gt;-d&lt;/aliases&gt;&lt;aliases&gt;--disk&lt;/aliases&gt;"
        "&lt;/param&gt;&lt;/method&gt;&lt;/obj&gt;"
        "</reflect:response></returnval></ExecuteSoapResponse>"
    )
    add_ok_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"><reflect:response>'
        "&lt;obj xmlns=&quot;urn:vim25&quot; xsi:type=&quot;xsd:string&quot;"
        " xmlns:xsi=&quot;http://www.w3.org/2001/XMLSchema-instance&quot;"
        " xmlns:xsd=&quot;http://www.w3.org/2001/XMLSchema&quot;&gt;"
        "Successfully added disks&lt;/obj&gt;"
        "</reflect:response></returnval></ExecuteSoapResponse>"
    )
    cliinfo_policy_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"><reflect:response>'
        "&lt;obj xmlns=&quot;urn:vim25&quot; xsi:type=&quot;VimCLIInfoInfo&quot;"
        " xmlns:xsi=&quot;http://www.w3.org/2001/XMLSchema-instance&quot;&gt;"
        "&lt;method&gt;&lt;name&gt;setdefault&lt;/name&gt;"
        "&lt;param&gt;&lt;name&gt;policy&lt;/name&gt;"
        "&lt;aliases&gt;-p&lt;/aliases&gt;&lt;/param&gt;"
        "&lt;param&gt;&lt;name&gt;policyclass&lt;/name&gt;"
        "&lt;aliases&gt;-c&lt;/aliases&gt;&lt;/param&gt;"
        "&lt;/method&gt;&lt;/obj&gt;"
        "</reflect:response></returnval></ExecuteSoapResponse>"
    )
    policy_ok_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"></returnval>'
        "</ExecuteSoapResponse>"
    )

    mock_requests.post.side_effect = [
        executer_resp,
        cliinfo_storagepool_resp,
        add_ok_resp,
        cliinfo_policy_resp,
        policy_ok_resp,
    ]

    add_res = self.client.execute_esxcli_soap([
        "vsan",
        "storagepool",
        "add",
        "-d",
        "eui.0001",
        "-d",
        "eui.0002",
    ])
    self.assertEqual(add_res, ["Successfully added disks"])

    # Verify repeated -d encoded as concatenated <disk> elements inside <val>
    add_req_xml = mock_requests.post.call_args_list[2].kwargs["data"].decode(
        "utf-8"
    )
    add_root = ElementTree.fromstring(add_req_xml)
    val_el = add_root.find(".//{urn:vim25}argument/{urn:vim25}val")
    self.assertIsNotNone(val_el)
    self.assertEqual(
        val_el.text, "<disk>eui.0001</disk><disk>eui.0002</disk>"
    )

    # Verify policy setdefault preserves FetchCLIInfo order (policy, policyclass)
    # and round-trips quotes cleanly across both XML parse layers.
    policy_str = '(("hostFailuresToTolerate" i0) ("forceProvisioning" i1))'
    self.client.execute_esxcli_soap(
        ["vsan", "policy", "setdefault", "-c", "vmem", "-p", policy_str]
    )
    pol_req_xml = mock_requests.post.call_args_list[4].kwargs["data"].decode(
        "utf-8"
    )
    pol_root = ElementTree.fromstring(pol_req_xml)
    arg_els = pol_root.findall(".//{urn:vim25}argument")
    self.assertEqual(len(arg_els), 2)
    self.assertEqual(arg_els[0].findtext("{urn:vim25}name"), "policy")
    self.assertEqual(arg_els[1].findtext("{urn:vim25}name"), "policyclass")
    inner_pol = ElementTree.fromstring(arg_els[0].findtext("{urn:vim25}val"))
    self.assertEqual(inner_pol.text, policy_str)

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_execute_esxcli_soap_cluster_get_and_fault(
      self, mock_connect, mock_get_host, mock_requests
  ):
    """Verifies parsing of DataObject rows and <reflect:fault> errors."""
    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="abc123"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._moId = "ha-host"
    mock_host._stub.cookie = 'vmware_soap_session="abc123"'
    mock_get_host.return_value = mock_host

    def _resp(body_xml):
      r = mock.MagicMock()
      r.status_code = 200
      r.text = (
          '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
          f"<soapenv:Body>{body_xml}</soapenv:Body></soapenv:Envelope>"
      )
      return r

    executer_resp = _resp(
        '<RetrieveManagedMethodExecuterResponse xmlns="urn:vim25">'
        "<returnval>ha-managed-method-executer</returnval>"
        "</RetrieveManagedMethodExecuterResponse>"
    )
    cliinfo_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"><reflect:response>'
        "&lt;obj xmlns=&quot;urn:vim25&quot; xsi:type=&quot;VimCLIInfoInfo&quot;"
        " xmlns:xsi=&quot;http://www.w3.org/2001/XMLSchema-instance&quot;&gt;"
        "&lt;method&gt;&lt;name&gt;get&lt;/name&gt;&lt;/method&gt;"
        "&lt;/obj&gt;</reflect:response></returnval></ExecuteSoapResponse>"
    )
    get_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"><reflect:response>'
        "&lt;obj xmlns=&quot;urn:vim25&quot; xsi:type=&quot;ClusterInfo&quot;"
        " xmlns:xsi=&quot;http://www.w3.org/2001/XMLSchema-instance&quot;&gt;"
        "&lt;Enabled&gt;true&lt;/Enabled&gt;&lt;/obj&gt;"
        "</reflect:response></returnval></ExecuteSoapResponse>"
    )
    fault_resp = _resp(
        '<ExecuteSoapResponse xmlns="urn:vim25">'
        '<returnval xmlns:reflect="urn:reflect"><reflect:fault>'
        "<reflect:faultMsg>EsxCLI.CLIFault.summary</reflect:faultMsg>"
        "<reflect:faultDetail>&lt;fault&gt;&lt;errMsg&gt;vSAN is not enabled"
        "&lt;/errMsg&gt;&lt;/fault&gt;</reflect:faultDetail>"
        "</reflect:fault></returnval></ExecuteSoapResponse>"
    )
    mock_requests.post.side_effect = [
        executer_resp,
        cliinfo_resp,
        get_resp,
        fault_resp,
    ]

    rows = self.client.execute_esxcli_soap(["vsan", "cluster", "get"])
    self.assertEqual(rows, [{"Enabled": "true"}])

    # Second call reuses cached executer_moid and FetchCLIInfo and surfaces fault
    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client.execute_esxcli_soap(["vsan", "cluster", "get"])
    self.assertIn("vSAN is not enabled", str(ctx.exception))

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_query_vsan_storage_pool_disks_parses_vsan_soap_response(
      self, mock_connect, mock_get_host, mock_requests
  ):
    """Verifies /vsan QueryDisksForVsan parses VimVsanHostDiskResultEx states."""
    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="abc123"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._stub.cookie = 'vmware_soap_session="abc123"'
    mock_host.configManager.vsanSystem._moId = "ha-vsan-system"
    mock_get_host.return_value = mock_host

    resp = mock.MagicMock()
    resp.status_code = 200
    resp.text = (
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body>"
        '<QueryDisksForVsanResponse xmlns="urn:vsan">'
        '<returnval xsi:type="VimVsanHostDiskResultEx"'
        ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        "<disk><canonicalName>eui.0001</canonicalName></disk>"
        "<state>eligible</state>"
        "<storagePoolDiskState>eligible</storagePoolDiskState>"
        "</returnval>"
        '<returnval xsi:type="VimVsanHostDiskResultEx"'
        ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        "<disk><canonicalName>eui.0002</canonicalName></disk>"
        "<state>inUse</state>"
        "<storagePoolDiskState>inUse</storagePoolDiskState>"
        "</returnval>"
        '<returnval xsi:type="VimVsanHostDiskResultEx"'
        ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        "<disk><canonicalName>t10.bootdisk</canonicalName></disk>"
        "<state>ineligible</state>"
        "<storagePoolDiskState>inEligible</storagePoolDiskState>"
        "</returnval>"
        "</QueryDisksForVsanResponse>"
        "</soapenv:Body></soapenv:Envelope>"
    )
    mock_requests.post.return_value = resp

    eligible, in_use = self.client.query_vsan_storage_pool_disks()
    self.assertEqual(eligible, ["eui.0001"])
    self.assertEqual(in_use, ["eui.0002"])
    post_url = mock_requests.post.call_args.args[0]
    self.assertEqual(post_url, "https://10.0.0.5:443/vsan")
    self.assertEqual(
        mock_requests.post.call_args.kwargs["headers"]["SOAPAction"],
        "urn:vsan/",
    )

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "disconnect")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_post_soap_http_500_soap_fault_raises_non_retryable_with_faultstring(
      self, mock_connect, mock_get_host, mock_disconnect, mock_requests
  ):
    """Verifies HTTP 500 SOAP 1.1 faults raise NonRetryableError with faultstring."""
    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="abc123"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._stub.cookie = 'vmware_soap_session="abc123"'
    mock_get_host.return_value = mock_host

    resp = mock.MagicMock()
    resp.status_code = 500
    resp.text = (
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body><soapenv:Fault>"
        "<faultcode>ServerFaultCode</faultcode>"
        "<faultstring>Invalid vSAN cluster state</faultstring>"
        "</soapenv:Fault></soapenv:Body></soapenv:Envelope>"
    )
    mock_requests.post.return_value = resp

    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client._post_soap("/vsan", "urn:vsan/", "<QueryDisksForVsan/>")
    self.assertIn("Invalid vSAN cluster state", str(ctx.exception))
    mock_disconnect.assert_not_called()

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_post_soap_http_500_non_xml_and_503_raise_retryable(
      self, mock_connect, mock_get_host, mock_requests
  ):
    """Verifies non-XML HTTP 500, SOAP-less 500, and HTTP 503 raise RetryableError."""
    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="abc123"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._stub.cookie = 'vmware_soap_session="abc123"'
    mock_get_host.return_value = mock_host

    for status, body_text in [
        (500, "Internal Server Error (plain text)"),
        (
            500,
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            "<soapenv:Body/></soapenv:Envelope>",
        ),
        (503, "Service Unavailable"),
    ]:
      resp = mock.MagicMock()
      resp.status_code = status
      resp.text = body_text
      mock_requests.post.return_value = resp
      with self.assertRaises(models.RetryableError):
        self.client._post_soap("/sdk", "urn:vim25", "<Test/>")

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "disconnect")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_post_soap_401_403_and_not_authenticated_fault_disconnect(
      self, mock_connect, mock_get_host, mock_disconnect, mock_requests
  ):
    """Verifies HTTP 401/403 and NotAuthenticated SOAP faults clear cached session."""
    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="stale"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._stub.cookie = 'vmware_soap_session="stale"'
    mock_get_host.return_value = mock_host

    for status in (401, 403):
      mock_disconnect.reset_mock()
      resp = mock.MagicMock()
      resp.status_code = status
      resp.text = "Unauthorized"
      mock_requests.post.return_value = resp
      with self.assertRaises(models.NonRetryableError):
        self.client._post_soap("/sdk", "urn:vim25", "<Test/>")
      mock_disconnect.assert_called_once()

    mock_disconnect.reset_mock()
    fault_resp = mock.MagicMock()
    fault_resp.status_code = 500
    fault_resp.text = (
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body><soapenv:Fault>"
        "<faultcode>ServerFaultCode</faultcode>"
        "<faultstring>The session is not authenticated.</faultstring>"
        "<detail>"
        '<NotAuthenticatedFault xmlns="urn:vim25"'
        ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        ' xsi:type="NotAuthenticated"/>'
        "</detail>"
        "</soapenv:Fault></soapenv:Body></soapenv:Envelope>"
    )
    mock_requests.post.return_value = fault_resp
    with self.assertRaises(models.NonRetryableError) as ctx:
      self.client._post_soap("/sdk", "urn:vim25", "<Test/>")
    self.assertIn("not authenticated", str(ctx.exception).lower())
    mock_disconnect.assert_called_once()

  @mock.patch("clients.esxi_client.requests")
  @mock.patch.object(esxi_client.ESXiClient, "get_host_system")
  @mock.patch.object(esxi_client.ESXiClient, "connect_pyvmomi")
  def test_post_soap_suppresses_urllib3_insecure_request_warning(
      self, mock_connect, mock_get_host, mock_requests
  ):
    """Verifies urllib3 InsecureRequestWarning is suppressed for self-signed ESXi SOAP calls."""
    import warnings  # pylint: disable=g-import-not-at-top

    if esxi_client.urllib3 is None:
      self.skipTest("urllib3 not installed")

    mock_si = mock.MagicMock()
    mock_si._stub.cookie = 'vmware_soap_session="abc123"'
    mock_connect.return_value = mock_si
    mock_host = mock.MagicMock()
    mock_host._stub.cookie = 'vmware_soap_session="abc123"'
    mock_get_host.return_value = mock_host

    ok_resp = mock.MagicMock()
    ok_resp.status_code = 200
    ok_resp.text = (
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body><Ok/></soapenv:Body></soapenv:Envelope>"
    )

    def _emit_warning(*_args, **_kwargs):
      warnings.warn(
          "Unverified HTTPS request",
          esxi_client.urllib3.exceptions.InsecureRequestWarning,
      )
      return ok_resp

    mock_requests.post.side_effect = _emit_warning

    with warnings.catch_warnings(record=True) as caught:
      warnings.simplefilter("always")
      self.client._post_soap("/sdk", "urn:vim25", "<Test/>")
    insecure_warnings = [
        w
        for w in caught
        if issubclass(
            w.category, esxi_client.urllib3.exceptions.InsecureRequestWarning
        )
    ]
    self.assertEqual(insecure_warnings, [])


if __name__ == "__main__":
  unittest.main()
