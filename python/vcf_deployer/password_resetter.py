"""Phase 2: ESXi Inventory Root Password Reset module.

Orchestrates root password initialization and reset on ESXi hosts:
- ESXi 9.1.2+ (root-locked images): one-time ephemeral SSH public-key bootstrap
  via GCE instance metadata (`smve-root-bootstrap-ssh-key`), setting root's
  password over stdin, finalizing key cleanup & bootbank persistence via
  `smve_startup finish-root-bootstrap`, and removing the metadata attribute
  (leaving SSH password login disabled as shipped).
- ESXi < 9.1.2 (legacy 9.1.1 images): idempotent pyVmomi password rotation from
  the legacy initial password (`google1!`).
"""

import base64
import concurrent.futures
import hashlib
import logging
import re
import time
from typing import Any, Optional, Tuple

from clients import esxi_client as esxi_client_mod
from clients import gcp_client as gcp_client_mod
import constants
import models
from utils import string_utils

try:
  import paramiko
except ImportError:
  paramiko = None

try:
  from pyVmomi import vim
except ImportError:
  vim = None


logger = logging.getLogger(constants.DeployerDefaults.LOGGER_NAME)

_PUBLIC_KEY_LINE_PATTERN = re.compile(r"^[^ \t\r\n]+ [A-Za-z0-9+/]+={0,2}$")


class PasswordResetter:
  """Orchestrates automated ESXi hypervisor root password reset."""

  def __init__(
      self, gcp: Optional[gcp_client_mod.GCPClient] = None
  ) -> None:
    """Initializes PasswordResetter.

    Args:
        gcp: Optional GCPClient instance required for ESXi 9.1.2+ instance
          metadata SSH-key bootstrap.
    """
    self.gcp = gcp

  @staticmethod
  def _requires_ssh_key_bootstrap(boot_image_name: str) -> bool:
    """Returns True if the ESXi boot image version ships with root locked.

    ESXi 9.1.2+ images ship with root locked (no default password) and require
    one-time SSH public-key bootstrap via GCE instance metadata. Earlier images
    (such as ESXi 9.1.1) continue using legacy password rotation.

    Args:
        boot_image_name: GCE boot disk source image name or URI.

    Returns:
        True if image version >= 9.1.2, False if image version < 9.1.2.

    Raises:
        models.ValidationError: If boot_image_name is missing or unparseable.
    """
    if not boot_image_name or not str(boot_image_name).strip():
      raise models.ValidationError(
          "ESXi boot_image_name is empty; cannot determine root password"
          " bootstrap protocol."
      )
    version_str = string_utils.parse_vcf_version_from_image(boot_image_name)
    version_tuple = tuple(int(part) for part in version_str.split("."))
    return version_tuple >= constants.PasswordResetDefaults.ROOT_LOCKED_MIN_VERSION

  @staticmethod
  def _generate_ephemeral_ssh_key() -> Tuple[Any, str]:
    """Generates an in-memory FIPS-compatible ECDSA P-256 SSH keypair.

    ESXi 9.1.2 sshd runs in FIPS mode and rejects ssh-ed25519 keys. The
    returned public key line strictly follows `<key-type> <base64>` with no
    options, comment, or extra whitespace, as required by smve_startup.

    Returns:
        Tuple of (in-memory Paramiko PKey, single-line OpenSSH public key).

    Raises:
        models.NonRetryableError: If paramiko is missing or key serialization
          violates the host contract.
    """
    if not paramiko:
      raise models.NonRetryableError(
          "paramiko package is not installed in interpreter."
      )
    pkey = paramiko.ECDSAKey.generate()
    key_type = pkey.get_name()
    key_b64 = pkey.get_base64()
    public_key_line = f"{key_type} {key_b64}"
    if not _PUBLIC_KEY_LINE_PATTERN.fullmatch(public_key_line):
      raise models.NonRetryableError(
          "Generated ephemeral SSH public key failed strict '<key-type>"
          " <base64>' format check."
      )
    return pkey, public_key_line

  @staticmethod
  def _public_key_digest_prefix(public_key_line: str) -> str:
    """Returns first 16 hex chars of SHA-256 of the SSH key wire blob."""
    try:
      blob = base64.b64decode(public_key_line.split(" ", 1)[1], validate=True)
      return hashlib.sha256(blob).hexdigest()[:16]
    except Exception:  # pylint: disable=broad-exception-caught
      return "unknown"

  @staticmethod
  def _close_ssh_quietly(ssh: Any) -> None:
    """Closes a Paramiko SSHClient ignoring cleanup exceptions."""
    if ssh is not None:
      try:
        ssh.close()
      except Exception:  # pylint: disable=broad-exception-caught
        pass

  @staticmethod
  def _extract_remote_host_key(ssh: Any) -> Optional[Any]:
    """Extracts the verified remote SSH host key for pinning reconnects."""
    get_transport = getattr(ssh, "get_transport", None)
    if not callable(get_transport):
      return None
    transport = get_transport()
    get_key = getattr(transport, "get_remote_server_key", None)
    if not callable(get_key):
      return None
    host_key = get_key()
    get_name = getattr(host_key, "get_name", None)
    asbytes = getattr(host_key, "asbytes", None)
    if (
        host_key is not None
        and callable(get_name)
        and callable(asbytes)
        and isinstance(get_name(), str)
        and isinstance(asbytes(), (bytes, bytearray))
    ):
      return host_key
    return None

  @staticmethod
  def _redact_secret(text: str, secret: str) -> str:
    """Redacts any occurrence of secret from diagnostic output strings."""
    if not text or not secret:
      return text
    return text.replace(secret, "[REDACTED]")

  def _is_password_already_set(self, host_ip: str, new_password: str) -> bool:
    """Returns True if ESXi host already accepts new_password over pyVmomi."""
    logger.info(
        "Verifying if host '%s' is already configured with new root password...",
        host_ip,
    )
    new_client = esxi_client_mod.ESXiClient(
        host_ip=host_ip,
        user=constants.PasswordResetDefaults.DEFAULT_ROOT_USER,
        password=new_password,
    )
    try:
      si = new_client.connect_pyvmomi()
      if si:
        logger.info(
            "Host '%s' is already authenticated with new root password; skipping"
            " reset.",
            host_ip,
        )
        return True
    except models.RetryableError:
      raise
    except Exception:  # pylint: disable=broad-exception-caught
      logger.debug(
          "Authentication with new password failed on '%s'. Proceeding"
          " with root password initialization/reset...",
          host_ip,
      )
    finally:
      new_client.disconnect()
    return False

  def reset_password(
      self, host_ip: str, old_password: str, new_password: str
  ) -> None:
    """Connects to ESXi via pyVmomi and updates the root password idempotently.

    Used for legacy ESXi images (< 9.1.2) that ship with an initial password.
    First attempts authentication using new_password. If successful, returns
    immediately as the host is already configured. Otherwise, connects using
    old_password and updates root credentials to new_password.

    Args:
        host_ip: Target ESXi host IP address.
        old_password: Active root password.
        new_password: New root password to set.

    Raises:
        models.DeployerError: If connection or password update fails.
    """
    if self._is_password_already_set(host_ip, new_password):
      return

    logger.info("Resetting root password on host '%s'...", host_ip)
    client = esxi_client_mod.ESXiClient(
        host_ip=host_ip,
        user=constants.PasswordResetDefaults.DEFAULT_ROOT_USER,
        password=old_password,
    )
    try:
      si = client.connect_pyvmomi()
      account_mgr = getattr(si.content, "accountManager", None)
      if not account_mgr:
        raise models.NonRetryableError(
            f"Account manager not found on host {host_ip}"
        )

      user_spec = getattr(
          vim.host, "HostAccountSpec", getattr(vim, "HostAccountSpec", None)
      )()
      if user_spec is None:
        raise models.NonRetryableError(
            "vim.host.HostAccountSpec type not found in pyVmomi"
        )
      user_spec.id = constants.PasswordResetDefaults.DEFAULT_ROOT_USER
      user_spec.password = new_password

      account_mgr.UpdateUser(user_spec)
      logger.info(
          "Successfully updated password for root on host '%s'.", host_ip
      )
    except Exception as exc:
      if isinstance(exc, (models.ValidationError, models.NonRetryableError)):
        raise exc
      raise models.DeployerError(
          f"Failed to reset root password on host '{host_ip}': {exc}"
      ) from exc
    finally:
      client.disconnect()

  def _poll_ssh_login_with_key(
      self,
      client: esxi_client_mod.ESXiClient,
      pkey: Any,
      details: models.GCEInstanceDetails,
      poll_interval_seconds: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_POLL_INTERVAL_SECONDS
      ),
      poll_timeout_seconds: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_POLL_TIMEOUT_SECONDS
      ),
  ) -> Any:
    """Polls SSH login with the ephemeral key until smve_startup installs it."""
    deadline = time.monotonic() + poll_timeout_seconds
    attempt = 0
    last_exc: Optional[Exception] = None

    while True:
      attempt += 1
      try:
        ssh = client.connect_ssh_with_key(
            pkey=pkey,
            timeout_seconds=(
                constants.PasswordResetDefaults.BOOTSTRAP_SSH_CONNECT_TIMEOUT_SECONDS
            ),
        )
        logger.info(
            "Authenticated via one-time SSH key on host '%s' (%s) on attempt"
            " %d.",
            details.short_name,
            details.primary_ip,
            attempt,
        )
        return ssh
      except models.NonRetryableError:
        raise
      except Exception as exc:  # pylint: disable=broad-exception-caught
        last_exc = exc
        remaining = deadline - time.monotonic()
        if remaining <= 0:
          raise models.NonRetryableError(
              f"Timed out after {poll_timeout_seconds}s waiting for one-time"
              f" SSH bootstrap login on host '{details.short_name}'"
              f" ({details.primary_ip}). Last error: {last_exc}. If the host"
              " already installed a previous bootstrap key whose private key"
              " was lost, the host must be recreated."
          ) from last_exc
        sleep_s = min(poll_interval_seconds, remaining)
        logger.debug(
            "Waiting for host '%s' (%s) to install bootstrap SSH key"
            " (attempt %d, retrying in %.1fs): %s",
            details.short_name,
            details.primary_ip,
            attempt,
            sleep_s,
            exc,
        )
        time.sleep(sleep_s)

  def _run_finish_root_bootstrap(
      self,
      client: esxi_client_mod.ESXiClient,
      ssh: Any,
      pkey: Any,
      details: models.GCEInstanceDetails,
      expected_host_key: Optional[Any] = None,
  ) -> Any:
    """Runs `/etc/init.d/smve_startup finish-root-bootstrap` and checks exit 0.

    Retries within the same bootstrap attempt (reconnecting with the same
    in-memory key and pinned SSH host key if the SSH transport dropped) on exit
    codes 5 and 6 where the host keeps its install marker for retry.

    Returns:
        The active SSHClient handle so the caller can close it cleanly.
    """
    max_attempts = (
        constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_MAX_ATTEMPTS
    )
    retry_delay = (
        constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_RETRY_DELAY_SECONDS
    )
    cmd = constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_COMMAND
    post_passwd_warning = (
        " Root's password was already changed while one-time SSH key and"
        " bootbank cleanup failed; re-running vcf_deployer will NOT finish"
        " cleanup because the new password already authenticates. The one-time"
        " key may remain in /etc/ssh/keys-root/authorized_keys and ConfigStore,"
        " and /altbootbank/state.tgz may remain locked. Run"
        f" '{cmd}' manually on the host (or recreate the host) and verify it"
        " exits 0."
    )

    for attempt in range(1, max_attempts + 1):
      try:
        if ssh is None:
          try:
            ssh = client.connect_ssh_with_key(
                pkey=pkey,
                timeout_seconds=(
                    constants.PasswordResetDefaults.BOOTSTRAP_SSH_CONNECT_TIMEOUT_SECONDS
                ),
                expected_host_key=expected_host_key,
            )
          except models.NonRetryableError as exc:
            raise models.NonRetryableError(
                f"'{cmd}' failed to reconnect with the ephemeral SSH key on"
                f" host '{details.short_name}' ({details.primary_ip}): {exc}."
                f"{post_passwd_warning}"
            ) from exc
        exit_code, out, err = client.run_command_on_ssh_session(
            ssh,
            cmd,
            timeout_seconds=(
                constants.PasswordResetDefaults.BOOTSTRAP_SSH_COMMAND_TIMEOUT_SECONDS
            ),
        )
      except models.RetryableError as exc:
        self._close_ssh_quietly(ssh)
        ssh = None
        if attempt == max_attempts:
          raise models.NonRetryableError(
              f"'{cmd}' failed due to SSH transport error on host"
              f" '{details.short_name}' ({details.primary_ip}) after"
              f" {max_attempts} attempt(s): {exc}.{post_passwd_warning}"
          ) from exc
        logger.warning(
            "SSH error during '%s' on '%s' (attempt %d/%d): %s. Reconnecting"
            " with ephemeral key in %ds...",
            cmd,
            details.primary_ip,
            attempt,
            max_attempts,
            exc,
            retry_delay,
        )
        time.sleep(retry_delay)
        continue

      output_summary = (out or err).strip()
      if exit_code == 0:
        logger.info(
            "Completed root bootstrap cleanup on host '%s' (%s): %s",
            details.short_name,
            details.primary_ip,
            output_summary or "ok",
        )
        return ssh

      if (
          exit_code
          == constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_LOCKED_EXIT_CODE
      ):
        raise models.NonRetryableError(
            f"'{cmd}' reported root is still locked (exit 3) on host"
            f" '{details.short_name}' ({details.primary_ip}): {output_summary}"
        )

      if (
          exit_code
          == constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_STATE_UNREADABLE_EXIT_CODE
      ):
        raise models.NonRetryableError(
            f"'{cmd}' could not read root state (exit 4) on host"
            f" '{details.short_name}' ({details.primary_ip}):"
            f" {output_summary}.{post_passwd_warning}"
        )

      if (
          exit_code
          in constants.PasswordResetDefaults.FINISH_ROOT_BOOTSTRAP_RETRYABLE_EXIT_CODES
      ):
        if attempt < max_attempts:
          logger.warning(
              "'%s' returned retryable exit code %d on host '%s' (%s)"
              " (attempt %d/%d): %s. Retrying in %ds...",
              cmd,
              exit_code,
              details.short_name,
              details.primary_ip,
              attempt,
              max_attempts,
              output_summary,
              retry_delay,
          )
          time.sleep(retry_delay)
          continue
        raise models.NonRetryableError(
            f"'{cmd}' failed with exit code {exit_code} on host"
            f" '{details.short_name}' ({details.primary_ip}) after"
            f" {max_attempts} attempts: {output_summary}.{post_passwd_warning}"
        )

      raise models.NonRetryableError(
          f"'{cmd}' returned unexpected exit code {exit_code} on host"
          f" '{details.short_name}' ({details.primary_ip}):"
          f" {output_summary}.{post_passwd_warning}"
      )

    return ssh

  def bootstrap_root_password(
      self,
      details: models.GCEInstanceDetails,
      new_password: str,
      poll_interval_seconds: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_POLL_INTERVAL_SECONDS
      ),
      poll_timeout_seconds: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_POLL_TIMEOUT_SECONDS
      ),
  ) -> None:
    """Initializes root password on a root-locked ESXi 9.1.2+ host.

    Implements the one-time SSH public-key bootstrap protocol while leaving
    SSH password/keyboard-interactive authentication disabled as shipped:
      1. Generate an ephemeral ECDSA P-256 keypair in memory only.
      2. Write the public key to the host's own instance metadata attribute
         `smve-root-bootstrap-ssh-key` (never project metadata).
      3. Poll SSH login as `root` with the private key until the host installs
         it, pinning the server's host key for any reconnects.
      4. Set the customer's root password via `passwd root` over stdin (never
         in a command string or CLI argument).
      5. Run `/etc/init.d/smve_startup finish-root-bootstrap` and verify exit
         code 0 so the one-time key is removed from authorized_keys and
         ConfigStore and configuration is saved to both bootbanks.
      6. Always remove `smve-root-bootstrap-ssh-key` from instance metadata,
         even if an earlier step failed.

    Args:
        details: Cached GCEInstanceDetails for the target ESXi host.
        new_password: Target customer root password from Secret Manager.
        poll_interval_seconds: Seconds between SSH login poll attempts.
        poll_timeout_seconds: Maximum seconds to wait for key installation.

    Raises:
        models.NonRetryableError: On terminal bootstrap, password, metadata,
          or finish-root-bootstrap failures.
    """
    metadata_attr = (
        constants.PasswordResetDefaults.BOOTSTRAP_SSH_KEY_METADATA_ATTR
    )
    if self._is_password_already_set(details.primary_ip, new_password):
      # Ensure no residual bootstrap metadata attribute remains from a prior
      # partial attempt before treating the host as cleanly bootstrapped.
      if self.gcp is not None:
        try:
          self.gcp.remove_instance_metadata_item(
              project=details.project,
              zone=details.zone,
              instance_name=details.short_name,
              key=metadata_attr,
          )
        except Exception as cleanup_exc:  # pylint: disable=broad-exception-caught
          logger.warning(
              "Host '%s' (%s) already accepts the target root password, but"
              " cleanup check for residual metadata attribute '%s' failed: %s",
              details.short_name,
              details.primary_ip,
              metadata_attr,
              cleanup_exc,
          )
      return

    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in new_password):
      raise models.NonRetryableError(
          f"Target ESXi root password for host '{details.short_name}'"
          f" ({details.primary_ip}) contains unsupported control characters or"
          " newlines."
      )

    if not self.gcp:
      raise models.NonRetryableError(
          "GCPClient is required for ESXi 9.1.2+ root SSH key bootstrap on"
          f" host '{details.short_name}' ({details.primary_ip})."
      )

    pkey, public_key_line = self._generate_ephemeral_ssh_key()
    key_type = public_key_line.split(" ", 1)[0]
    key_digest = self._public_key_digest_prefix(public_key_line)
    logger.info(
        "Initiating ESXi 9.1.2+ one-time SSH key root bootstrap on host '%s'"
        " (%s) using ephemeral %s key (blob sha256 %s)...",
        details.short_name,
        details.primary_ip,
        key_type,
        key_digest,
    )

    client = esxi_client_mod.ESXiClient(
        host_ip=details.primary_ip,
        user=constants.PasswordResetDefaults.DEFAULT_ROOT_USER,
        password="",
    )
    ssh = None
    bootstrap_error: Optional[BaseException] = None
    metadata_write_attempted = False
    try:
      metadata_write_attempted = True
      try:
        self.gcp.set_instance_metadata_item(
            project=details.project,
            zone=details.zone,
            instance_name=details.short_name,
            key=metadata_attr,
            value=public_key_line,
        )
      except models.RetryableError as exc:
        # Convert ambiguous/timed-out metadata writes to NonRetryableError so
        # outer retries never discard the live keypair and generate a second
        # key that the host would ignore if the first write committed.
        raise models.NonRetryableError(
            f"Failed to set instance metadata attribute '{metadata_attr}' on"
            f" host '{details.short_name}' ({details.primary_ip}): {exc}"
        ) from exc

      ssh = self._poll_ssh_login_with_key(
          client=client,
          pkey=pkey,
          details=details,
          poll_interval_seconds=poll_interval_seconds,
          poll_timeout_seconds=poll_timeout_seconds,
      )
      pinned_host_key = self._extract_remote_host_key(ssh)

      # Step 4: Set customer's root password over stdin (never in CLI args).
      logger.info(
          "Setting root password via stdin on host '%s' (%s)...",
          details.short_name,
          details.primary_ip,
      )
      try:
        exit_code, out, err = client.run_command_on_ssh_session(
            ssh,
            constants.PasswordResetDefaults.PASSWD_ROOT_COMMAND,
            stdin_data=f"{new_password}\n{new_password}\n",
            timeout_seconds=(
                constants.PasswordResetDefaults.BOOTSTRAP_SSH_COMMAND_TIMEOUT_SECONDS
            ),
        )
      except models.RetryableError as exc:
        raise models.NonRetryableError(
            f"SSH transport error while setting root password on host"
            f" '{details.short_name}' ({details.primary_ip}):"
            f" {self._redact_secret(str(exc), new_password)}"
        ) from exc
      if exit_code != 0:
        safe_output = self._redact_secret((err or out).strip(), new_password)
        raise models.NonRetryableError(
            f"Failed to set root password on host '{details.short_name}'"
            f" ({details.primary_ip}) via passwd (exit {exit_code}):"
            f" {safe_output}"
        )

      # Step 5: Remove one-time key and persist configuration to both bootbanks.
      ssh = self._run_finish_root_bootstrap(
          client=client,
          ssh=ssh,
          pkey=pkey,
          details=details,
          expected_host_key=pinned_host_key,
      )
      logger.info(
          "Successfully bootstrapped root password on host '%s' (%s).",
          details.short_name,
          details.primary_ip,
      )
    except BaseException as exc:
      bootstrap_error = exc
      raise
    finally:
      self._close_ssh_quietly(ssh)
      # Step 6: Always clear the bootstrap key from instance metadata.
      if metadata_write_attempted:
        try:
          self.gcp.remove_instance_metadata_item(
              project=details.project,
              zone=details.zone,
              instance_name=details.short_name,
              key=metadata_attr,
          )
        except Exception as cleanup_exc:  # pylint: disable=broad-exception-caught
          logger.error(
              "Failed to remove instance metadata attribute '%s' from host '%s'"
              " (%s): %s",
              metadata_attr,
              details.short_name,
              details.primary_ip,
              cleanup_exc,
          )
          if bootstrap_error is None:
            if isinstance(cleanup_exc, models.NonRetryableError):
              raise
            raise models.NonRetryableError(
                f"Root bootstrap succeeded on host '{details.short_name}'"
                f" ({details.primary_ip}), but failed to remove instance"
                f" metadata attribute '{metadata_attr}': {cleanup_exc}"
            ) from cleanup_exc

  def reset_host_password(
      self, details: models.GCEInstanceDetails, new_password: str
  ) -> None:
    """Dispatches password initialization/reset based on the host ESXi image."""
    if self._requires_ssh_key_bootstrap(details.boot_image_name):
      self.bootstrap_root_password(details=details, new_password=new_password)
    else:
      self.reset_password(
          details.primary_ip,
          constants.PasswordResetDefaults.DEFAULT_INITIAL_SECRET,
          new_password,
      )

  def reset_esxi_inventory_passwords(
      self,
      context: models.ValidationContext,
      batch_size: int = constants.PasswordResetDefaults.DEFAULT_BATCH_SIZE,
  ) -> None:
    """Executes Phase 2 password rotation across inventory in parallel batches.

    Args:
        context: ValidationContext holding host mappings and target password.
        batch_size: Max number of concurrent host resets per batch (default 10).
    """
    logger.info(
        "Phase 2: Initiating inventory root password reset across hosts..."
    )
    if not context.esxi_nodes:
      logger.warning(
          "No ESXi host mappings found in ValidationContext; skipping."
      )
      return

    hosts = list(context.esxi_nodes.values())
    new_password = context.new_esxi_root_password
    total_hosts = len(hosts)
    total_batches = (total_hosts + batch_size - 1) // batch_size

    logger.info(
        "Parallelizing password reset for %d host(s) across %d batch(es)"
        " (batch size: %d)...",
        total_hosts,
        total_batches,
        batch_size,
    )

    for batch_num in range(total_batches):
      batch_start = batch_num * batch_size
      batch_end = min(batch_start + batch_size, total_hosts)
      current_batch = hosts[batch_start:batch_end]

      logger.info(
          "Processing batch %d/%d (%d host(s))...",
          batch_num + 1,
          total_batches,
          len(current_batch),
      )

      with concurrent.futures.ThreadPoolExecutor(
          max_workers=len(current_batch)
      ) as executor:
        future_to_host = {
            executor.submit(
                self.reset_host_password,
                details,
                new_password,
            ): details
            for details in current_batch
        }

        for future in concurrent.futures.as_completed(future_to_host):
          details = future_to_host[future]
          try:
            future.result()
          except Exception as exc:
            logger.error(
                "Password reset failed for host %s (%s): %s",
                getattr(details, "short_name", details.primary_ip),
                details.primary_ip,
                exc,
            )
            raise

    logger.info("Phase 2 inventory root password rotation concluded cleanly.")

