"""Phase 3b: vSAN Setup module.

Handles automated vSAN Express Storage Architecture (ESA) cluster init,
port 443 SOAP disk eligibility discovery (`/vsan` `QueryDisksForVsan`), bulk
storage pool disk claiming (`esxcli vsan storagepool add` over SOAP), and
default storage policy binding (`esxcli vsan policy setdefault` over SOAP)
without requiring SSH password authentication.
"""

import logging
import time
from typing import Any, List, Set, Tuple

from clients import esxi_client as esxi_client_mod
import constants
import models

logger = logging.getLogger(constants.DeployerDefaults.LOGGER_NAME)


class VSANManager:
  """Orchestrates idempotent vSAN ESA initialization and storage pool control."""

  def __init__(self, esxi: esxi_client_mod.ESXiClient) -> None:
    """Initializes VSANManager with target ESXiClient wrapper.

    Args:
        esxi: Initialized ESXiClient connected to target hypervisor.
    """
    self.esxi = esxi

  def setup_vsan(self) -> None:
    """Executes Phase 3b vSAN ESA cluster initialization and storage disk claim.

    Step A: Checks cluster active state via SOAP esxcli (vsan cluster get). If
            active, skips init; otherwise executes vsan cluster new -x true.
    Step B: Queries vSAN ESA disk states via ESXi's /vsan SOAP API
            (QueryDisksForVsan), partitioning devices into In-Use and Eligible.
    Step C: If eligible drives exist, compiles a single batch command to claim
            all disks concurrently (vsan storagepool add -d ...). Skips cleanly
            if all disks are already in use.
    Step D: Assigns default VM storage policies via SOAP esxcli
            (vsan policy setdefault).

    Raises:
        models.DeployerError: If cluster creation or storage claiming fails.
    """
    logger.info("Phase 3b: Starting vSAN ESA initialization and disk checks...")

    # Step 0 & A: Idempotency check and cluster instantiation
    self._check_and_init_cluster()

    # Step B: Port 443 /vsan API Disk Discovery
    eligible_disks, in_use_disks = self._query_storage_pool_disks()

    logger.info(
        "Disk discovery complete: Found %d already in-use and %d eligible for"
        " storage pool addition.",
        len(in_use_disks),
        len(eligible_disks),
    )

    # Step C: Bulk Disk Claiming
    if not eligible_disks:
      if in_use_disks:
        logger.info(
            "Step C: No eligible disks found to add to Storage Pool, but found"
            " disks already in-use. Skipping claim."
        )
      else:
        logger.info(
            "Step C: No eligible or in-use disks found to add to Storage Pool."
        )
        raise models.NonRetryableError(
            "No eligible or in-use disks found to add to Storage Pool."
        )
    else:
      logger.info(
          "Step C: Found %d eligible disk(s). Claiming via SOAP esxcli...",
          len(eligible_disks),
      )
      self._claim_disks_in_bulk(eligible_disks)

    # Step D: Default Policy Binding via SOAP esxcli
    logger.info(
        "Step D: Configuring %d default vSAN policies via SOAP esxcli...",
        len(constants.VSANConstants.DEFAULT_VSAN_POLICIES),
    )
    for p in constants.VSANConstants.DEFAULT_VSAN_POLICIES:
      self._bind_default_policies(p["type"], p["policy"])

    logger.info("vSAN ESA cluster configuration completed successfully.")

  @staticmethod
  def _is_cluster_enabled(rows: List[Any]) -> bool:
    """Returns True if SOAP `esxcli vsan cluster get` rows indicate enabled."""
    for row in rows or []:
      if isinstance(row, dict):
        for key, val in row.items():
          if str(key).strip().lower() == "enabled":
            if isinstance(val, list):
              if any(str(v).strip().lower() == "true" for v in val):
                return True
            elif str(val).strip().lower() == "true":
              return True
      else:
        text = str(row).lower()
        if "enabled: true" in text or "enabled:true" in text:
          return True
    return False

  def _check_and_init_cluster(self) -> None:
    """Checks cluster status via SOAP esxcli; instantiates ESA cluster if needed."""
    logger.info("Checking vSAN cluster status via SOAP esxcli...")
    is_enabled = False
    try:
      rows = self.esxi.execute_esxcli_soap(["vsan", "cluster", "get"])
      is_enabled = self._is_cluster_enabled(rows)
    except models.NonRetryableError as exc:
      lower_err = str(exc).lower()
      if "not enabled" in lower_err or "not in a vsan" in lower_err:
        logger.info(
            "vSAN cluster get reported vSAN is not enabled (%s); initializing.",
            exc,
        )
        is_enabled = False
      else:
        raise

    if is_enabled:
      logger.info("vSAN cluster is already enabled. Skipping initialization.")
    else:
      logger.info("Step A: Initializing vSAN ESA via SOAP esxcli...")
      self.esxi.execute_esxcli_soap(["vsan", "cluster", "new", "-x", "true"])

  def _get_claimed_storage_pool_devices(self) -> Set[str]:
    """Returns canonical device names currently mounted in vSAN storage pool."""
    try:
      rows = self.esxi.execute_esxcli_soap(["vsan", "storagepool", "list"])
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug(
          "Could not cross-check 'vsan storagepool list' during disk"
          " discovery: %s",
          exc,
      )
      return set()
    claimed: Set[str] = set()
    for row in rows or []:
      if isinstance(row, dict):
        for field in ("Device", "DisplayName"):
          val = str(row.get(field) or "").strip()
          if val:
            claimed.add(val)
    return claimed

  def _query_storage_pool_disks(
      self,
      ready_timeout_seconds: int = (
          constants.VSANConstants.VSAN_API_READY_TIMEOUT_SECONDS
      ),
      poll_interval_seconds: int = (
          constants.VSANConstants.VSAN_API_READY_POLL_INTERVAL_SECONDS
      ),
  ) -> Tuple[List[str], List[str]]:
    """Queries eligible and in-use ESA storage pool disks via /vsan SOAP API.

    Polls transiently unavailable `/vsan` responses (HTTP 503 while `vsanmgmtd`
    finishes starting immediately after `vsan cluster new -x true`) and
    cross-checks against `vsan storagepool list` so disks already claimed are
    never re-submitted even while `vsanmgmtd`'s disk cache refreshes.

    Returns:
        Tuple of (eligible_disks, in_use_disks) canonical device name lists.
    """
    logger.info(
        "Step B: Fetching eligible storage pool disks via ESXi /vsan API..."
    )
    deadline = time.monotonic() + ready_timeout_seconds
    attempt = 0
    while True:
      attempt += 1
      try:
        eligible_disks, in_use_disks = (
            self.esxi.query_vsan_storage_pool_disks()
        )
        break
      except models.RetryableError as exc:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
          raise
        sleep_s = min(poll_interval_seconds, remaining)
        logger.info(
            "ESXi /vsan API not ready yet (attempt %d): %s. Retrying in"
            " %.1fs...",
            attempt,
            exc,
            sleep_s,
        )
        time.sleep(sleep_s)

    if eligible_disks:
      claimed = self._get_claimed_storage_pool_devices()
      if claimed:
        still_eligible: List[str] = []
        merged_in_use: List[str] = list(in_use_disks)
        for disk in eligible_disks:
          if disk in claimed:
            if disk not in merged_in_use:
              merged_in_use.append(disk)
          else:
            still_eligible.append(disk)
        eligible_disks = still_eligible
        in_use_disks = merged_in_use

    return eligible_disks, in_use_disks

  def _claim_disks_in_bulk(self, eligible_disks: List[str]) -> None:
    """Compiles a single consolidated batch command to claim disks concurrently.

    Args:
        eligible_disks: List of disk device names (e.g. eui.0000... or naa...).
    """
    args = ["vsan", "storagepool", "add"]
    for disk in eligible_disks:
      args.extend(["-d", disk])
    logger.info(
        "Claiming %d disks in a single bulk operation...", len(eligible_disks)
    )
    self.esxi.execute_esxcli_soap(args)
    logger.info("All disks successfully added to the Storage Pool.")

  def _bind_default_policies(self, policy_class: str, policy_name: str) -> None:
    """Assigns requested storage policies using SOAP esxcli."""
    logger.info("Setting policy for %s...", policy_class)
    self.esxi.execute_esxcli_soap(
        ["vsan", "policy", "setdefault", "-c", policy_class, "-p", policy_name]
    )

