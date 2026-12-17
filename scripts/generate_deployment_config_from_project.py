#!/usr/bin/env python3
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Generate deployment configuration from an existing GCP project.

Reads the resources that already exist in a provisioned GCP project (whether
created through the Google Cloud console or Terraform) and writes two
configuration files:

1. management_domain_deployment_input.json -> VCF Installer deployment JSON.
2. python_scripts_input_config.json        -> vcf_deployer input config.

The script is read-only. It only runs gcloud list/describe commands (plus
`gcloud config get-value project` when --project-id is omitted) and never
creates, updates, or deletes any cloud resource.

Expected workflow:
  1. Provision subnets, bare-metal nodes, NEGs, and appliance forwarding rules
     in the project.
  2. Run scripts/cloud_dns/vcf_cloud_dns_sync.py --sync-all to create the DNS
     records.
  3. Run this script:
       python3 generate_deployment_config_from_project.py \\
         --project-id PROJECT_ID \\
         --vpc-network VPC_NETWORK_NAME \\
         --output-dir ./out

What is discovered:
  - ESXi hosts: z3 bare-metal instances attached to the VPC. hostSpecs use
    each host's FQDN from its Cloud DNS A record.
  - Management subnet: the untagged primary NIC (nic0) of the hosts.
  - vMotion / vSAN / NSX TEP subnets and VLANs: the VLAN NICs of the hosts.
    Roles are matched by subnet name ("vmotion", "vsan", "nsx"/"tep"); use
    --vmotion-subnet / --vsan-subnet / --nsx-tep-subnet if names differ.
  - Appliance IPs: forwarding rules named [<prefix>-]<appliance>-fr, following
    the standard naming convention (for example "vcf-sddcm-fr", "vcf-vc01-fr").
  - Appliance FQDNs: Cloud DNS A records that point at the appliance IPs.
  - Deployment model: HA when ops02/ops03/nsx03/nsx04 exist, SIMPLE otherwise.
  - VCF version: from the ESXi boot image name of the first host.
  - DNS server: a Cloud DNS inbound forwarder IP on a standard (non-L2) subnet
    in the hosts' region.
  Only subnets, forwarding rules and DNS forwarders in the hosts' region are
  used.

Values that cannot be discovered (passwords, SSL thumbprints, offline depot
CIDR) are written as "<user_should_input...>" placeholders.

This script uses only Python standard libraries (no external dependencies).
"""

import argparse
import dataclasses
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, SCRIPTS_DIR)

import export_deployment_config  # pylint: disable=g-import-not-at-top

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("VCF-Config-From-Project")

# ==============================================================================
# Constants
# ==============================================================================

PLACEHOLDER = "<user_should_input>"
LOCAL_USER_PASSWORD_PLACEHOLDER = "<user_should_input_secret_manager_vcf-localuser-password>"

# Default deployment constants.
NTP_SERVER = "169.254.169.254"
DEFAULT_MTU = 8896

ESXI_MACHINE_TYPE_RE = re.compile(r"^z3-highmem-192(-highlssd)?-metal$")
ESXI_IMAGE_FAMILY_RE = re.compile(r"/family/astra-vcf-([0-9]+)-([0-9]+)-([0-9]+)$")
ESXI_IMAGE_VERSION_RE_4 = re.compile(
    r"esxi-([0-9a-zA-Z]{1,3})-([0-9a-zA-Z]{1,3})-([0-9a-zA-Z]{1,3})-([0-9a-zA-Z]{1,3})-"
)
ESXI_IMAGE_VERSION_RE_3 = re.compile(
    r"esxi-([0-9a-zA-Z]{1,3})-([0-9a-zA-Z]{1,3})-([0-9a-zA-Z]{1,3})-"
)

OFFLINE_DEPOT_DNS_SUFFIX = ".selfmanagedvmwareengine.goog."
OFFLINE_DEPOT_SUBNET_PREFIX = "offline-depot"
FORWARDING_RULE_SUFFIX = "-fr"

# Standard appliance keys used when naming load balancers and forwarding
# rules ("<prefix>-<key>-lb" / "<prefix>-<key>-fr").
REQUIRED_APPLIANCE_KEYS = (
    "sddcm",
    "vc01",
    "nsx01",
    "nsx02",
    "ops01",
    "collector",
    "license",
    "vsp01",
    "fleetlcm",
    "shared01",
    "vidb",
)
HA_ONLY_APPLIANCE_KEYS = ("ops02", "ops03", "nsx03", "nsx04")
VSRT_APPLIANCE_KEYS = tuple(f"vsrt{i:02d}" for i in range(1, 13))
# Forwarding rules on the NSX TEP subnet; used only to confirm which VLAN NIC
# subnet is the TEP subnet.
NSX_TEP_SUBNET_APPLIANCE_KEYS = (
    "nsx-tep-edge01",
    "nsx-tep-edge02",
    "nsx-uplink-vip",
    "nsx-uplink-edge01",
    "nsx-uplink-edge02",
)
ALL_APPLIANCE_KEYS = (
    REQUIRED_APPLIANCE_KEYS
    + HA_ONLY_APPLIANCE_KEYS
    + VSRT_APPLIANCE_KEYS
    + NSX_TEP_SUBNET_APPLIANCE_KEYS
)
# Appliance keys that need a DNS name in the deployment JSON.
FQDN_APPLIANCE_KEYS = REQUIRED_APPLIANCE_KEYS + HA_ONLY_APPLIANCE_KEYS

ROLE_VMOTION = "vmotion"
ROLE_VSAN = "vsan"
ROLE_NSX_TEP = "nsx_tep"
# Console order of the VLAN NICs, used only when subnet names give no hint.
CONSOLE_VLAN_NIC_ORDER = (ROLE_VMOTION, ROLE_VSAN, ROLE_NSX_TEP)
ROLE_NAME_HINTS = {
    ROLE_VMOTION: re.compile(r"vmotion", re.IGNORECASE),
    ROLE_VSAN: re.compile(r"vsan", re.IGNORECASE),
    ROLE_NSX_TEP: re.compile(r"nsx|tep", re.IGNORECASE),
}
ROLE_LABELS = {ROLE_VMOTION: "vMotion", ROLE_VSAN: "vSAN", ROLE_NSX_TEP: "NSX TEP"}

VSP_POOL_SIZE = len(VSRT_APPLIANCE_KEYS)
NSX_TEP_POOL_MIN_SIZE = 8
# Upper bound for a single read-only gcloud call.
GCLOUD_TIMEOUT_SECONDS = 300

# ==============================================================================
# Errors and data types
# ==============================================================================


class GcloudError(RuntimeError):
  """Raised when a gcloud command fails."""


class DiscoveryError(RuntimeError):
  """Raised when the project does not contain what the deployment JSON needs."""

  def __init__(self, problems: Sequence[str]):
    self.problems = list(problems)
    super().__init__(
        "Cannot generate deployment configuration:\n"
        + "\n".join(f"  - {p}" for p in self.problems)
    )


@dataclasses.dataclass
class ProjectSnapshot:
  """Raw gcloud data read from the project."""

  project: str
  vpc_network: str
  instances: List[Dict[str, Any]]
  subnets: List[Dict[str, Any]]
  forwarding_rules: List[Dict[str, Any]]
  managed_zones: List[Dict[str, Any]]
  # Managed zone name -> record sets in that zone.
  record_sets: Dict[str, List[Dict[str, Any]]]
  dns_resolver_addresses: List[Dict[str, Any]]
  # Instance name -> source image URL of its boot disk.
  boot_images: Dict[str, str]


@dataclasses.dataclass
class Options:
  """User overrides for discovery."""

  zone: Optional[str] = None
  prefix: Optional[str] = None
  domain: Optional[str] = None
  vmotion_subnet: Optional[str] = None
  vsan_subnet: Optional[str] = None
  nsx_tep_subnet: Optional[str] = None
  nsx_tep_pool: Optional[Tuple[str, str]] = None
  version: Optional[str] = None


@dataclasses.dataclass
class SubnetInfo:
  name: str
  cidr: str
  gateway: str


@dataclasses.dataclass
class Host:
  instance_name: str
  hostname: str
  mgmt_ip: str
  vmotion_ip: str
  vsan_ip: str
  nsx_tep_ip: str


@dataclasses.dataclass
class Appliance:
  key: str
  forwarding_rule: str
  forwarding_rule_path: str
  ip: str
  fqdn: Optional[str] = None


@dataclasses.dataclass
class Topology:
  """Everything needed to build the deployment configuration."""

  project: str
  region: str
  zone: str
  domain: str
  prefix: str
  deployment_model: str
  hosts: List[Host]
  mgmt_subnet: SubnetInfo
  role_subnets: Dict[str, SubnetInfo]
  vlans: Dict[str, int]
  appliances: Dict[str, Appliance]
  nameserver: Optional[str]
  version: Optional[str]
  # Exactly one of vsp_range / vsp_addresses is set.
  vsp_range: Optional[Tuple[str, str]]
  vsp_addresses: Optional[List[str]]
  nsx_tep_pool: Tuple[str, str]
  warnings: List[str]

  @property
  def is_ha(self) -> bool:
    return self.deployment_model == "HA"

  def fqdn(self, key: str) -> str:
    return self.appliances[key].fqdn or PLACEHOLDER


# ==============================================================================
# Small helpers
# ==============================================================================


def basename(url: Optional[str]) -> str:
  """Returns the last path segment of a GCP resource URL."""
  return (url or "").rstrip("/").split("/")[-1]


def ip_to_int(ip: str) -> int:
  return int(ipaddress.IPv4Address(ip.strip()))


def int_to_ip(value: int) -> str:
  return str(ipaddress.IPv4Address(value))


def sort_ips(ips: Sequence[str]) -> List[str]:
  return sorted(ips, key=ip_to_int)


def is_contiguous_ips(sorted_ips: Sequence[str]) -> bool:
  """Returns True if sorted_ips is non-empty, unique, and has no gaps."""
  if not sorted_ips:
    return False
  ints = [ip_to_int(ip) for ip in sorted_ips]
  return len(set(ints)) == len(ints) and ints[-1] - ints[0] + 1 == len(ints)


def parse_ip_range(value: str) -> Tuple[str, str]:
  """Parses "START-END" into a validated (start, end) tuple."""
  parts = [p.strip() for p in value.split("-")]
  if len(parts) != 2:
    raise argparse.ArgumentTypeError(f"Expected START-END, got '{value}'.")
  try:
    start, end = ip_to_int(parts[0]), ip_to_int(parts[1])
  except ValueError as e:
    raise argparse.ArgumentTypeError(f"Invalid IP range '{value}': {e}") from e
  if start > end:
    raise argparse.ArgumentTypeError(f"Range start is after range end: '{value}'.")
  return parts[0], parts[1]


def version_from_image(image: str) -> Optional[str]:
  """Derives the VCF version from an ESXi image reference.

  An image family .../family/astra-vcf-M-m-p gives "M.m.p.0"; an exact image
  name esxi-M-m-p[-u]-<build>-... is parsed from its name.
  """
  match = ESXI_IMAGE_FAMILY_RE.search(image)
  if match:
    return ".".join(match.groups()) + ".0"
  name = basename(image)
  match = ESXI_IMAGE_VERSION_RE_4.search(name)
  if match:
    return ".".join(match.groups())
  match = ESXI_IMAGE_VERSION_RE_3.search(name)
  if match:
    return ".".join(match.groups()) + ".0"
  return None


def split_forwarding_rule_name(name: str) -> Optional[Tuple[str, str]]:
  """Splits "<prefix>-<key>-fr" into (prefix, key) for known appliance keys.

  Returns None if the name does not follow the standard naming convention.
  The prefix is "" when the forwarding rule has no prefix.
  """
  if not name.endswith(FORWARDING_RULE_SUFFIX):
    return None
  base = name[: -len(FORWARDING_RULE_SUFFIX)]
  # Longest key first so "nsx-tep-edge01" wins over "edge01"-like suffixes.
  for key in sorted(ALL_APPLIANCE_KEYS, key=len, reverse=True):
    if base == key:
      return "", key
    if base.endswith("-" + key):
      return base[: -len(key) - 1], key
  return None


def forwarding_rule_path(fr: Dict[str, Any], project: str) -> str:
  """Returns "projects/P/regions/R/forwardingRules/N"."""
  path = resource_path(fr.get("selfLink", ""))
  if path:
    return path
  return f"projects/{project}/regions/{basename(fr.get('region'))}/forwardingRules/{fr['name']}"


def resource_path(url: str) -> str:
  """Returns the "projects/..." part of a GCP resource URL, or "" if absent."""
  marker = "projects/"
  return url[url.index(marker):] if marker in url else ""


# ==============================================================================
# Step 1: read the project (gcloud, read-only)
# ==============================================================================


def run_gcloud(args: List[str]) -> Any:
  """Runs a read-only gcloud command and returns parsed JSON output."""
  cmd = ["gcloud"] + args + ["--format=json"]
  logger.debug("Running: %s", " ".join(cmd))
  try:
    result = subprocess.run(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, text=True,
        timeout=GCLOUD_TIMEOUT_SECONDS,
    )
  except FileNotFoundError as e:
    raise GcloudError("'gcloud' executable not found in PATH.") from e
  except subprocess.TimeoutExpired as e:
    raise GcloudError(
        f"gcloud command timed out after {GCLOUD_TIMEOUT_SECONDS}s: {' '.join(cmd)}"
    ) from e
  except subprocess.CalledProcessError as e:
    raise GcloudError(
        f"gcloud command failed (exit code {e.returncode}): {' '.join(cmd)}\n{(e.stderr or '').strip()}"
    ) from e
  try:
    return json.loads(result.stdout) if result.stdout.strip() else []
  except json.JSONDecodeError as e:
    raise GcloudError(f"Invalid JSON from gcloud command: {' '.join(cmd)}") from e


def is_esxi_host(instance: Dict[str, Any]) -> bool:
  return bool(ESXI_MACHINE_TYPE_RE.match(basename(instance.get("machineType"))))


def is_forward_zone_for_vpc(zone: Dict[str, Any], vpc_network: str) -> bool:
  """True for private forward zones bound to the VPC.

  Excludes reverse zones, the offline depot zone, and zones that hold no
  records of their own (forwarding, peering, Service Directory, reverse lookup).
  """
  if zone.get("visibility") != "private":
    return False
  if any(zone.get(k) for k in ("forwardingConfig", "peeringConfig", "serviceDirectoryConfig", "reverseLookupConfig")):
    return False
  dns_name = zone.get("dnsName", "").lower()
  if dns_name.endswith(".in-addr.arpa.") or dns_name.endswith(OFFLINE_DEPOT_DNS_SUFFIX):
    return False
  networks = (zone.get("privateVisibilityConfig") or {}).get("networks") or []
  return any(basename(n.get("networkUrl")) == vpc_network for n in networks)


def collect_snapshot(
    project: str, vpc_network: str, zone: Optional[str] = None
) -> ProjectSnapshot:
  """Reads all resources needed for discovery. Makes no changes to the project.

  Args:
      project: GCP project ID.
      vpc_network: VPC network name of the ESXi hosts.
      zone: Optional zone of the ESXi hosts, used to pick which host's boot
          image to read when hosts span several zones.
  """
  proj = f"--project={project}"
  vpc_filter = f"network.basename()={vpc_network}"

  logger.info("Reading compute instances in VPC '%s'...", vpc_network)
  instances = run_gcloud([
      "compute", "instances", "list", proj,
      f"--filter=networkInterfaces[].network.basename()={vpc_network}",
  ])
  logger.info("Reading subnets...")
  subnets = run_gcloud(["compute", "networks", "subnets", "list", proj, f"--filter={vpc_filter}"])
  logger.info("Reading forwarding rules...")
  forwarding_rules = run_gcloud(["compute", "forwarding-rules", "list", proj, f"--filter={vpc_filter}"])
  logger.info("Reading Cloud DNS zones and records...")
  managed_zones = run_gcloud(["dns", "managed-zones", "list", proj])
  record_sets: Dict[str, List[Dict[str, Any]]] = {}
  for managed_zone in managed_zones:
    if is_forward_zone_for_vpc(managed_zone, vpc_network):
      record_sets[managed_zone["name"]] = run_gcloud(
          ["dns", "record-sets", "list", proj, f"--zone={managed_zone['name']}"]
      )
  logger.info("Reading Cloud DNS inbound forwarder addresses...")
  dns_resolver_addresses = run_gcloud(
      ["compute", "addresses", "list", proj, "--filter=purpose=DNS_RESOLVER"]
  )

  boot_images: Dict[str, str] = {}
  hosts = sorted(
      (i for i in instances if is_esxi_host(i) and (not zone or basename(i.get("zone")) == zone)),
      key=lambda i: i["name"],
  )
  if hosts:
    host = hosts[0]
    boot_disk = next((d for d in host.get("disks", []) if d.get("boot")), None)
    if boot_disk and boot_disk.get("source"):
      logger.info("Reading boot image of '%s'...", host["name"])
      disk = run_gcloud([
          "compute", "disks", "describe", basename(boot_disk["source"]), proj,
          f"--zone={basename(host.get('zone'))}",
      ])
      if isinstance(disk, dict) and disk.get("sourceImage"):
        boot_images[host["name"]] = disk["sourceImage"]

  return ProjectSnapshot(
      project=project,
      vpc_network=vpc_network,
      instances=instances,
      subnets=subnets,
      forwarding_rules=forwarding_rules,
      managed_zones=managed_zones,
      record_sets=record_sets,
      dns_resolver_addresses=dns_resolver_addresses,
      boot_images=boot_images,
  )


# ==============================================================================
# Step 2: work out the topology from the snapshot
# ==============================================================================


def _primary_nic(instance: Dict[str, Any]) -> Optional[Dict[str, Any]]:
  for nic in instance.get("networkInterfaces", []):
    if nic.get("vlan") is None:
      return nic
  return None


def _vlan_nics(instance: Dict[str, Any]) -> List[Dict[str, Any]]:
  return [n for n in instance.get("networkInterfaces", []) if n.get("vlan") is not None]


def _assign_vlan_roles(
    candidate_subnets: List[str],
    overrides: Dict[str, Optional[str]],
    tep_subnet_from_frs: Optional[str],
    warnings: List[str],
    problems: List[str],
) -> Dict[str, str]:
  """Maps vMotion/vSAN/NSX TEP roles to subnet names."""
  roles: Dict[str, str] = {}
  for role, name in overrides.items():
    if name:
      if name not in candidate_subnets:
        problems.append(
            f"--{role.replace('_', '-')}-subnet '{name}' is not attached to the hosts' VLAN NICs "
            f"(found: {', '.join(candidate_subnets) or 'none'})."
        )
      if name in roles.values():
        problems.append(
            f"Subnet '{name}' is given for more than one of --vmotion-subnet, --vsan-subnet, "
            "--nsx-tep-subnet."
        )
      roles[role] = name

  if ROLE_NSX_TEP not in roles and tep_subnet_from_frs in candidate_subnets:
    roles[ROLE_NSX_TEP] = tep_subnet_from_frs

  for role in CONSOLE_VLAN_NIC_ORDER:
    if role in roles:
      continue
    taken = set(roles.values())
    matches = [s for s in candidate_subnets if s not in taken and ROLE_NAME_HINTS[role].search(s)]
    if len(matches) == 1:
      roles[role] = matches[0]

  missing = [r for r in CONSOLE_VLAN_NIC_ORDER if r not in roles]
  if missing:
    remaining = [s for s in candidate_subnets if s not in set(roles.values())]
    if len(remaining) == len(missing):
      for role, subnet in zip(missing, remaining):
        roles[role] = subnet
        warnings.append(
            f"{ROLE_LABELS[role]} subnet guessed as '{subnet}' from console NIC order. "
            f"Pass --{role.replace('_', '-')}-subnet to set it explicitly."
        )
    else:
      problems.append(
          "Could not tell which VLAN NIC subnet is "
          + ", ".join(ROLE_LABELS[r] for r in missing)
          + f" (VLAN NIC subnets: {', '.join(candidate_subnets) or 'none'}). "
          "Pass --vmotion-subnet, --vsan-subnet and --nsx-tep-subnet."
      )

  if tep_subnet_from_frs and roles.get(ROLE_NSX_TEP) and roles[ROLE_NSX_TEP] != tep_subnet_from_frs:
    problems.append(
        f"NSX TEP subnet is '{roles[ROLE_NSX_TEP]}', but the NSX edge/uplink forwarding rules "
        f"are on '{tep_subnet_from_frs}'."
    )
  return roles


def _select_dns_zone(
    snap: ProjectSnapshot, opts: Options, host_domains: List[str], problems: List[str]
) -> Optional[Dict[str, Any]]:
  candidates = [z for z in snap.managed_zones if is_forward_zone_for_vpc(z, snap.vpc_network)]

  def dns_name_is(zone: Dict[str, Any], domain: str) -> bool:
    return zone.get("dnsName", "").lower() == domain.strip(".").lower() + "."

  if opts.domain:
    zone = next((z for z in candidates if dns_name_is(z, opts.domain)), None)
    if not zone:
      problems.append(
          f"No private Cloud DNS zone for '{opts.domain}' is bound to VPC '{snap.vpc_network}'."
      )
    return zone
  if len(candidates) == 1:
    return candidates[0]
  if not candidates:
    problems.append(
        f"No private forward Cloud DNS zone is bound to VPC '{snap.vpc_network}'. "
        "Run scripts/cloud_dns/vcf_cloud_dns_sync.py --sync-all first."
    )
    return None
  for domain in host_domains:
    zone = next((z for z in candidates if dns_name_is(z, domain)), None)
    if zone:
      return zone
  problems.append(
      "More than one private DNS zone is bound to the VPC ("
      + ", ".join(z.get("dnsName", "") for z in candidates)
      + "). Pass --domain."
  )
  return None


def _pick_dns_name(names: List[str], hint: str) -> str:
  """Picks the DNS name whose first label best matches the hint."""
  def score(name: str) -> Tuple[int, str]:
    label = name.split(".")[0]
    if label == hint:
      return (0, name)
    if label.endswith("-" + hint):
      return (1, name)
    return (2, name)
  return sorted(names, key=score)[0]


def discover(snap: ProjectSnapshot, opts: Options) -> Topology:
  """Builds a Topology from a ProjectSnapshot. Raises DiscoveryError on gaps."""
  problems: List[str] = []
  warnings: List[str] = []

  # --- Hosts ---------------------------------------------------------------
  hosts_raw = [i for i in snap.instances if is_esxi_host(i)]
  if opts.zone:
    hosts_raw = [i for i in hosts_raw if basename(i.get("zone")) == opts.zone]
  if not hosts_raw:
    raise DiscoveryError([
        f"No z3 bare-metal ESXi instances found in VPC '{snap.vpc_network}'"
        + (f" (zone {opts.zone})." if opts.zone else ".")
    ])
  zones = sorted({basename(i.get("zone")) for i in hosts_raw})
  if len(zones) > 1:
    raise DiscoveryError([f"ESXi hosts span several zones ({', '.join(zones)}). Pass --zone."])
  zone = zones[0]
  region = zone.rsplit("-", 1)[0]

  # Subnets, forwarding rules and DNS forwarders are regional; only use the
  # ones in the hosts' region (same-named subnets can exist in other regions).
  def in_region(resource: Dict[str, Any]) -> bool:
    return basename(resource.get("region")) == region

  regional_subnets = [s for s in snap.subnets if in_region(s)]
  subnets_by_name = {s["name"]: s for s in regional_subnets}
  regional_frs = [fr for fr in snap.forwarding_rules if in_region(fr)]

  mgmt_subnets = set()
  for inst in hosts_raw:
    nic = _primary_nic(inst)
    if not nic or not nic.get("networkIP"):
      problems.append(f"Host '{inst['name']}' has no untagged primary NIC with an IP.")
      continue
    mgmt_subnets.add(basename(nic.get("subnetwork")))
  if len(mgmt_subnets) > 1:
    problems.append(f"Hosts use different management subnets: {', '.join(sorted(mgmt_subnets))}.")
  if problems:
    raise DiscoveryError(problems)
  mgmt_subnet_name = mgmt_subnets.pop()

  candidate_subnets: List[str] = []
  for inst in sorted(hosts_raw, key=lambda i: i["name"]):
    for nic in _vlan_nics(inst):
      name = basename(nic.get("subnetwork"))
      if name not in candidate_subnets:
        candidate_subnets.append(name)

  # --- Forwarding rules ----------------------------------------------------
  parsed_frs: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
  for fr in regional_frs:
    split = split_forwarding_rule_name(fr.get("name", ""))
    if not split or not fr.get("IPAddress"):
      continue
    prefix, key = split
    parsed_frs.setdefault(prefix, []).append((key, fr))

  if opts.prefix is not None:
    prefix = opts.prefix.rstrip("-")
    if prefix not in parsed_frs:
      raise DiscoveryError([
          f"No appliance forwarding rules use prefix '{prefix}'. Prefixes found: "
          + (", ".join(repr(p) for p in sorted(parsed_frs)) or "none")
          + "."
      ])
  else:
    full_sets = [p for p, frs in parsed_frs.items() if {"sddcm", "vc01"} <= {k for k, _ in frs}]
    if len(full_sets) == 1:
      prefix = full_sets[0]
    elif not parsed_frs:
      raise DiscoveryError([
          f"No appliance forwarding rules (for example '<prefix>-sddcm-fr') found in VPC "
          f"'{snap.vpc_network}'."
      ])
    elif not full_sets and len(parsed_frs) == 1:
      # Only one prefix: use it so the missing-rule check below names what is missing.
      prefix = next(iter(parsed_frs))
    elif not full_sets:
      raise DiscoveryError([
          "Several appliance forwarding rule prefixes found ("
          + ", ".join(repr(p) for p in sorted(parsed_frs))
          + "), and none has both sddcm-fr and vc01-fr. Pass --prefix."
      ])
    else:
      raise DiscoveryError([
          "Several appliance forwarding rule prefixes found ("
          + ", ".join(repr(p) for p in sorted(parsed_frs))
          + "). Pass --prefix."
      ])

  appliances: Dict[str, Appliance] = {}
  for key, fr in parsed_frs[prefix]:
    if key in appliances:
      problems.append(f"Two forwarding rules map to appliance '{key}'.")
      continue
    appliances[key] = Appliance(
        key=key,
        forwarding_rule=fr["name"],
        forwarding_rule_path=forwarding_rule_path(fr, snap.project),
        ip=fr["IPAddress"],
    )

  def fr_name(key: str) -> str:
    return f"{prefix}-{key}-fr" if prefix else f"{key}-fr"

  missing = [k for k in REQUIRED_APPLIANCE_KEYS + VSRT_APPLIANCE_KEYS if k not in appliances]
  if missing:
    problems.append("Missing appliance forwarding rules: " + ", ".join(fr_name(k) for k in missing) + ".")

  ha_present = [k for k in HA_ONLY_APPLIANCE_KEYS if k in appliances]
  if not ha_present:
    deployment_model = "SIMPLE"
  elif len(ha_present) == len(HA_ONLY_APPLIANCE_KEYS):
    deployment_model = "HA"
  else:
    deployment_model = "HA"
    problems.append(
        "Some but not all HA appliances exist. Missing: "
        + ", ".join(fr_name(k) for k in HA_ONLY_APPLIANCE_KEYS if k not in appliances)
        + "."
    )

  tep_fr_subnets = {
      basename(fr.get("subnetwork"))
      for key, fr in parsed_frs[prefix]
      if key in NSX_TEP_SUBNET_APPLIANCE_KEYS and fr.get("subnetwork")
  }
  tep_subnet_from_frs = tep_fr_subnets.pop() if len(tep_fr_subnets) == 1 else None

  # --- VLAN NIC roles ------------------------------------------------------
  roles = _assign_vlan_roles(
      candidate_subnets,
      {
          ROLE_VMOTION: opts.vmotion_subnet,
          ROLE_VSAN: opts.vsan_subnet,
          ROLE_NSX_TEP: opts.nsx_tep_subnet,
      },
      tep_subnet_from_frs,
      warnings,
      problems,
  )
  if problems:
    raise DiscoveryError(problems)

  def subnet_info(name: str) -> SubnetInfo:
    s = subnets_by_name.get(name)
    if not s:
      problems.append(f"Subnet '{name}' not found in VPC '{snap.vpc_network}'.")
      return SubnetInfo(name=name, cidr="", gateway="")
    return SubnetInfo(name=name, cidr=s["ipCidrRange"], gateway=s.get("gatewayAddress", ""))

  mgmt_subnet = subnet_info(mgmt_subnet_name)
  role_subnets = {role: subnet_info(name) for role, name in roles.items()}

  # --- Per-host IPs and VLANs ----------------------------------------------
  vlans: Dict[str, int] = {}
  host_ips: List[Dict[str, str]] = []
  for inst in hosts_raw:
    ips = {"name": inst["name"], "mgmt": _primary_nic(inst)["networkIP"]}
    by_subnet = {basename(n.get("subnetwork")): n for n in _vlan_nics(inst)}
    for role, subnet_name in roles.items():
      nic = by_subnet.get(subnet_name)
      if not nic or not nic.get("networkIP"):
        problems.append(f"Host '{inst['name']}' has no NIC on {ROLE_LABELS[role]} subnet '{subnet_name}'.")
        continue
      ips[role] = nic["networkIP"]
      vlan = int(nic["vlan"])
      if vlans.setdefault(role, vlan) != vlan:
        problems.append(f"Hosts use different {ROLE_LABELS[role]} VLAN IDs ({vlans[role]} and {vlan}).")
    host_ips.append(ips)
  if problems:
    raise DiscoveryError(problems)

  # --- DNS -----------------------------------------------------------------
  host_domains = []
  for inst in hosts_raw:
    hostname = inst.get("hostname") or ""
    if "." in hostname:
      host_domains.append(hostname.split(".", 1)[1])
  dns_zone = _select_dns_zone(snap, opts, host_domains, problems)
  if problems:
    raise DiscoveryError(problems)
  domain = dns_zone["dnsName"].rstrip(".")

  names_by_ip: Dict[str, List[str]] = {}
  for record in snap.record_sets.get(dns_zone["name"], []):
    if record.get("type") != "A":
      continue
    for ip in record.get("rrdatas", []):
      names_by_ip.setdefault(ip, []).append(record["name"].rstrip("."))

  needed_fqdn_keys = [k for k in FQDN_APPLIANCE_KEYS if k in appliances]
  missing_dns = []
  for key in needed_fqdn_keys:
    app = appliances[key]
    names = names_by_ip.get(app.ip, [])
    if not names:
      missing_dns.append(f"{app.forwarding_rule} ({app.ip})")
      continue
    app.fqdn = _pick_dns_name(names, key)

  hosts: List[Host] = []
  for ips in host_ips:
    names = names_by_ip.get(ips["mgmt"], [])
    if not names:
      missing_dns.append(f"host {ips['name']} ({ips['mgmt']})")
      continue
    fqdn = _pick_dns_name(names, ips["name"])
    hosts.append(Host(
        instance_name=ips["name"],
        hostname=fqdn,
        mgmt_ip=ips["mgmt"],
        vmotion_ip=ips[ROLE_VMOTION],
        vsan_ip=ips[ROLE_VSAN],
        nsx_tep_ip=ips[ROLE_NSX_TEP],
    ))
  if missing_dns:
    problems.append(
        f"No A record in DNS zone '{dns_zone['name']}' ({domain}) for: "
        + ", ".join(missing_dns)
        + ". Run scripts/cloud_dns/vcf_cloud_dns_sync.py --sync-all and try again."
    )
  if problems:
    raise DiscoveryError(problems)

  # Host order follows vMotion IPs. VCF hands out the vSAN
  # and NSX TEP pool IPs to hosts in the same order, so those IPs must sort the
  # same way or a host gets another host's IP.
  hosts.sort(key=lambda h: ip_to_int(h.vmotion_ip))
  for label, attr in (("vSAN", "vsan_ip"), ("NSX TEP", "nsx_tep_ip")):
    ints = [ip_to_int(getattr(h, attr)) for h in hosts]
    if ints != sorted(ints):
      warnings.append(
          f"{label} IPs are not in the same order as vMotion IPs across hosts. VCF Installer "
          f"assigns IPs in host order, so hosts may get each other's {label} IP."
      )
  for label, net_type, attr in (
      ("vMotion", "VMOTION", "vmotion_ip"),
      ("vSAN", "VSAN", "vsan_ip"),
  ):
    sorted_net_ips = sort_ips([getattr(h, attr) for h in hosts])
    if not is_contiguous_ips(sorted_net_ips):
      warnings.append(
          f"{label} host IPs are not contiguous ({', '.join(sorted_net_ips)}), so "
          f"networkSpecs[{net_type}] uses 'includeIpAddress' instead of "
          "'includeIpAddressRanges'. Upload the JSON directly to VCF Installer "
          "validation and avoid editing it in the wizard."
      )

  # --- DNS server ----------------------------------------------------------
  # Cloud DNS inbound forwarding doesn't answer queries on L2 (ARP broadcast)
  # subnets, so only forwarder IPs on standard subnets in the region are used,
  # preferring a non offline-depot subnet. Subnets are matched by full resource
  # path so a same-named subnet in another VPC can't be picked.
  standard_subnets = {
      resource_path(s.get("selfLink", "")): s["name"]
      for s in regional_subnets
      if not s.get("resolveSubnetMask") and s.get("selfLink")
  }
  resolvers = sorted(
      (
          (standard_subnets[resource_path(a.get("subnetwork", ""))], a["address"])
          for a in snap.dns_resolver_addresses
          if a.get("address") and resource_path(a.get("subnetwork", "")) in standard_subnets
      ),
      key=lambda item: (item[0].startswith(OFFLINE_DEPOT_SUBNET_PREFIX), item[0], ip_to_int(item[1])),
  )
  nameserver: Optional[str] = resolvers[0][1] if resolvers else None
  if not nameserver:
    warnings.append(
        f"No Cloud DNS inbound forwarder IP on a standard (non-L2) subnet in {region}. "
        "dnsSpec.nameservers and dns_server are left as placeholders. Inbound forwarding doesn't "
        "work from L2 subnets: create a standard subnet in the VPC with inbound forwarding enabled "
        "on the DNS policy, or fill in your DNS server IP by hand."
    )

  # --- VCF version ---------------------------------------------------------
  version = opts.version
  if not version:
    image = next((snap.boot_images[h.instance_name] for h in hosts if h.instance_name in snap.boot_images), "")
    version = version_from_image(image) if image else None
    if not version:
      warnings.append(
          f"Could not read the VCF version from the boot image ('{basename(image) or 'unknown'}'). "
          "Pass --version."
      )

  # --- VSP pool (the 12 vsrt forwarding rule IPs) -------------------------
  # Consecutive IPs are written as ipRange. When forwarding rule IPs are
  # assigned automatically (for example in the console) they are often
  # scattered; those are written as an explicit address list.
  vsrt_ips = sort_ips([appliances[k].ip for k in VSRT_APPLIANCE_KEYS])
  vsp_range: Optional[Tuple[str, str]] = None
  vsp_addresses: Optional[List[str]] = None
  if len(set(vsrt_ips)) != VSP_POOL_SIZE:
    problems.append(f"The vsrt forwarding rules share IPs ({', '.join(vsrt_ips)}); each needs its own IP.")
  elif ip_to_int(vsrt_ips[-1]) - ip_to_int(vsrt_ips[0]) + 1 == VSP_POOL_SIZE:
    vsp_range = (vsrt_ips[0], vsrt_ips[-1])
  else:
    vsp_addresses = vsrt_ips
    logger.info(
        "The 12 vsrt forwarding rule IPs are not consecutive (the console default), so "
        "vspClusterSpec.ipv4Pool is written as an 'addresses' list."
    )

  # --- NSX host TEP pool ---------------------------------------------------
  # Default TEP pool range: from the lowest host TEP IP to that + 2 * hosts.
  # The pool must start at the hosts' own TEP NIC IPs: VCF hands out pool IPs
  # to hosts in order, and the IP it gives each host must match the host's GCE
  # NIC IP (a pool that skipped them failed host overlay validation). On
  # console setups the NSX edge forwarding rules usually sit inside this range;
  # a console-built bring-up with that overlap succeeded.
  tep_subnet = role_subnets[ROLE_NSX_TEP]
  tep_net = ipaddress.ip_network(tep_subnet.cidr, strict=False)
  host_tep_ints = sorted(ip_to_int(h.nsx_tep_ip) for h in hosts)
  if opts.nsx_tep_pool:
    lo, hi = ip_to_int(opts.nsx_tep_pool[0]), ip_to_int(opts.nsx_tep_pool[1])
  else:
    lo = host_tep_ints[0]
    hi = lo + 2 * len(hosts)
  pool_label = f"NSX host TEP pool {int_to_ip(lo)}-{int_to_ip(hi)}"
  # GCP reserves the first two and last two addresses of every subnet.
  if lo < int(tep_net.network_address) + 2 or hi > int(tep_net.broadcast_address) - 2:
    problems.append(
        f"{pool_label} is outside the usable range of subnet {tep_subnet.cidr} "
        "(GCP reserves the first two and last two addresses)."
    )
  missing_hosts = [int_to_ip(ip) for ip in host_tep_ints if not lo <= ip <= hi]
  if missing_hosts:
    warnings.append(
        f"{pool_label} does not include the hosts' TEP NIC IPs {', '.join(missing_hosts)}. "
        "Host overlay validation fails unless the pool covers those IPs."
    )
  if hi - lo + 1 < NSX_TEP_POOL_MIN_SIZE:
    warnings.append(
        f"{pool_label} has {hi - lo + 1} IPs; VCF Installer validation may reject pools smaller "
        f"than {NSX_TEP_POOL_MIN_SIZE}. Pass --nsx-tep-pool START-END if it does."
    )
  tep_pool = (int_to_ip(lo), int_to_ip(hi))

  if problems:
    raise DiscoveryError(problems)

  return Topology(
      project=snap.project,
      region=region,
      zone=zone,
      domain=domain,
      prefix=prefix,
      deployment_model=deployment_model,
      hosts=hosts,
      mgmt_subnet=mgmt_subnet,
      role_subnets=role_subnets,
      vlans=vlans,
      appliances=appliances,
      nameserver=nameserver,
      version=version,
      vsp_range=vsp_range,
      vsp_addresses=vsp_addresses,
      nsx_tep_pool=tep_pool,
      warnings=warnings,
  )


# ==============================================================================
# Step 3: build the two configuration files
# ==============================================================================


def _network_spec(
    network_type: str, subnet: SubnetInfo, vlan_id: int, port_group: str,
    include_ips: Optional[List[str]] = None,
) -> Dict[str, Any]:
  spec: Dict[str, Any] = {
      "networkType": network_type,
      "subnet": subnet.cidr,
      "gateway": subnet.gateway,
  }
  if include_ips:
    ordered_ips = sort_ips(include_ips)
    if is_contiguous_ips(ordered_ips):
      spec["includeIpAddressRanges"] = [
          {"startIpAddress": ordered_ips[0], "endIpAddress": ordered_ips[-1]}
      ]
    else:
      spec["includeIpAddress"] = ordered_ips
  spec.update({
      "vlanId": vlan_id,
      "mtu": DEFAULT_MTU,
      "portGroupKey": f"mgmt-domain-cl01-vds01-pg-{port_group}",
      "activeUplinks": ["uplink0"],
      "teamingPolicy": "loadbalance_loadbased",
      "ipAddressVersion": "IPv4",
      "standbyUplinks": [],
  })
  return spec


def build_management_config(topo: Topology) -> Dict[str, Any]:
  """Builds the VCF Installer deployment input JSON."""
  nsx_managers = ["nsx02", "nsx03", "nsx04"] if topo.is_ha else ["nsx02"]
  ops_nodes = [("ops01", "master"), ("ops02", "replica"), ("ops03", "data")] if topo.is_ha else [("ops01", "master")]
  vmotion = topo.role_subnets[ROLE_VMOTION]
  vsan = topo.role_subnets[ROLE_VSAN]
  tep = topo.role_subnets[ROLE_NSX_TEP]

  return {
      "version": topo.version or PLACEHOLDER,
      "vcfInstanceName": "vcf1",
      "sddcId": "mgmt-domain",
      "ceipEnabled": True,
      "workflowType": "VCF",
      "dnsSpec": {
          "subdomain": topo.domain,
          "nameservers": [topo.nameserver or PLACEHOLDER],
      },
      "ntpServers": [NTP_SERVER],
      "hostSpecs": [
          {
              "hostname": h.hostname,
              "sslThumbprint": PLACEHOLDER,
              "credentials": {"username": "root", "password": PLACEHOLDER},
          }
          for h in topo.hosts
      ],
      "vcenterSpec": {
          "vcenterHostname": topo.fqdn("vc01"),
          "vmSize": "small",
          "storageSize": "lstorage",
          "ssoDomain": "vsphere.local",
          "useExistingDeployment": False,
      },
      "clusterSpec": {
          "datacenterName": "mgmt-domain-dc01",
          "clusterName": "mgmt-domain-cl01",
      },
      "dvsSpecs": [
          {
              "dvsName": "mgmt-domain-cl01-vds01",
              "vmnicsToUplinks": [{"id": "vmnic0", "uplink": "uplink0"}],
              "networks": ["MANAGEMENT", "VMOTION", "VSAN"],
              "mtu": DEFAULT_MTU,
              "nsxTeamings": [{"policy": "LOADBALANCE_SRCID", "activeUplinks": ["uplink0"]}],
              "nsxtSwitchConfig": {
                  "transportZones": [{"name": "overlay-tz-mgmt-nsxt", "transportType": "OVERLAY"}],
                  "hostSwitchOperationalMode": "STANDARD",
              },
          }
      ],
      "nsxtSpec": {
          "vipFqdn": topo.fqdn("nsx01"),
          "nsxtManagers": [{"hostname": topo.fqdn(k)} for k in nsx_managers],
          "transportVlanId": topo.vlans[ROLE_NSX_TEP],
          "nsxtManagerSize": "medium",
          "ipAddressPoolSpec": {
              "name": "mgmt-domain-cl01-tep01",
              "description": "mgmt-domain-cl01-tep01 descr",
              "subnets": [
                  {
                      "cidr": tep.cidr,
                      "gateway": tep.gateway,
                      "ipAddressPoolRanges": [
                          {"start": topo.nsx_tep_pool[0], "end": topo.nsx_tep_pool[1]}
                      ],
                  }
              ],
          },
          "useExistingDeployment": False,
      },
      "networkSpecs": [
          _network_spec("MANAGEMENT", topo.mgmt_subnet, 0, "esx-mgmt"),
          _network_spec(
              "VMOTION", vmotion, topo.vlans[ROLE_VMOTION], "vmotion",
              sort_ips([h.vmotion_ip for h in topo.hosts]),
          ),
          _network_spec(
              "VSAN", vsan, topo.vlans[ROLE_VSAN], "vsan",
              sort_ips([h.vsan_ip for h in topo.hosts]),
          ),
      ],
      "sddcManagerSpec": {
          "hostname": topo.fqdn("sddcm"),
          "localUserPassword": LOCAL_USER_PASSWORD_PLACEHOLDER,
          "useExistingDeployment": True,
          "sslThumbprint": "",
      },
      "datastoreSpec": {
          "vsanSpec": {
              "datastoreName": "mgmt-domain-cl01-ds-vsan01",
              "vsanDedup": False,
              "failuresToTolerate": 1,
              "esaConfig": {"enabled": True, "skipHclAutoDiskClaim": True},
              "encryptionConfig": {"dataInTransitConfig": {"enable": False}},
          }
      },
      "vspClusterSpec": {
          "ipv4Pool": (
              {"ipRange": {"startIpAddress": topo.vsp_range[0], "endIpAddress": topo.vsp_range[1]}}
              if topo.vsp_range
              else {"addresses": list(topo.vsp_addresses or [])}
          ),
          "platformFqdn": topo.fqdn("vsp01"),
          "instanceFqdn": topo.fqdn("shared01"),
          "fleetFqdn": topo.fqdn("fleetlcm"),
          "size": "small_ha" if topo.is_ha else "small",
          "name": "vmsp-01",
          "internalClusterCidrIpv4": "198.18.0.0/15",
      },
      "fleetLcmSpec": {"hostname": topo.fqdn("fleetlcm")},
      "sddcLcmSpec": {"hostname": topo.fqdn("shared01")},
      "fleetDepotSpec": {},
      "telemetryAcceptorSpec": {},
      "vidbSpec": {"size": "small", "hostname": topo.fqdn("vidb")},
      "saltSpec": {},
      "saltRaasSpec": {},
      "vcfOperationsSpec": {
          "nodes": [
              # Use a placeholder so the operator sets a real password like
              # every other credential.
              {"hostname": topo.fqdn(k), "rootUserPassword": PLACEHOLDER, "type": t}
              for k, t in ops_nodes
          ],
          "adminUserPassword": PLACEHOLDER,
          "applianceSize": "medium",
          "loadBalancerFqdn": "",
          "useExistingDeployment": False,
      },
      "vcfOperationsCollectorSpec": {
          "applianceSize": "small",
          "hostname": topo.fqdn("collector"),
          "useExistingDeployment": False,
      },
      "licenseServerSpec": {"hostname": topo.fqdn("license")},
  }


def build_python_config(topo: Topology) -> Dict[str, Any]:
  """Builds the vcf_deployer input config."""
  node_names = sorted(h.instance_name for h in topo.hosts)
  return {
      "project": topo.project,
      "zone": topo.zone,
      "gce_nodes": node_names,
      "esxi_root_password_secret": PLACEHOLDER,
      "vcf_deployment_config": {
          "target_gce_node": node_names[0],
          "offline_depot_subnet_cidr": PLACEHOLDER,
          "vcf_appliance_root_password_secret": PLACEHOLDER,
          "vcf_appliance_local_user_password_secret": PLACEHOLDER,
          "vcf_installer_ip_source": topo.appliances["sddcm"].forwarding_rule_path,
          "vcf_installer_fqdn": topo.fqdn("sddcm"),
          "dns_server": topo.nameserver or PLACEHOLDER,
      },
  }


def summarize(topo: Topology) -> str:
  lines = [
      f"Project / zone      : {topo.project} / {topo.zone}",
      f"Domain              : {topo.domain}",
      f"Appliance prefix    : {topo.prefix or '(none)'}",
      f"Deployment model    : {topo.deployment_model}",
      f"VCF version         : {topo.version or PLACEHOLDER}",
      f"DNS server          : {topo.nameserver or PLACEHOLDER}",
      f"Management subnet   : {topo.mgmt_subnet.name} ({topo.mgmt_subnet.cidr})",
  ]
  for role in CONSOLE_VLAN_NIC_ORDER:
    s = topo.role_subnets[role]
    lines.append(f"{ROLE_LABELS[role] + ' subnet':<20}: {s.name} ({s.cidr}), VLAN {topo.vlans[role]}")
  if topo.vsp_range:
    lines.append(f"VSP pool            : {topo.vsp_range[0]}-{topo.vsp_range[1]}")
  else:
    lines.append(f"VSP pool            : {', '.join(topo.vsp_addresses or [])}")
  lines.append(f"NSX host TEP pool   : {topo.nsx_tep_pool[0]}-{topo.nsx_tep_pool[1]}")
  lines.append("Hosts (vMotion order):")
  width = max(len(h.hostname) for h in topo.hosts)
  for h in topo.hosts:
    lines.append(
        f"  {h.hostname:<{width}}  mgmt {h.mgmt_ip:<15} vmotion {h.vmotion_ip:<15} "
        f"vsan {h.vsan_ip:<15} tep {h.nsx_tep_ip}"
    )
  return "\n".join(lines)


def format_thumbprint_command(project: str, vpc_network: str) -> str:
  """Returns a copy-pasteable jumpbox command to fetch ESXi SSL thumbprints."""
  return (
      "gcloud compute instances list \\\n"
      f"    --project={project} \\\n"
      f'    --filter="labels.gcve-node=true AND networkInterfaces.network~/{vpc_network}$" \\\n'
      '    --format="value(hostname,networkInterfaces[0].networkIP)" \\\n'
      "  | while read -r host ip; do\n"
      '      echo -n "${host}: "\n'
      '      timeout 5 openssl s_client -connect "${ip}:443" -servername "${host}"'
      " </dev/null 2>/dev/null \\\n"
      "        | openssl x509 -fingerprint -sha256 -noout | cut -d= -f2\n"
      "    done"
  )


# ==============================================================================
# CLI
# ==============================================================================


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
  parser = argparse.ArgumentParser(
      description=(
          "Generate the VCF Installer deployment JSON and vcf_deployer config from resources "
          "that already exist in a GCP project (read-only)."
      ),
      formatter_class=argparse.RawDescriptionHelpFormatter,
  )
  parser.add_argument("--project-id", help="GCP project ID (default: gcloud active project).")
  parser.add_argument("--vpc-network", required=True, help="VPC network of the ESXi hosts.")
  parser.add_argument("--output-dir", default=".", help="Directory for the output files (default: .).")
  parser.add_argument(
      "--output-mgmt",
      help="Path of the VCF Installer JSON (default: "
      f"<output-dir>/{export_deployment_config.DEFAULT_MGMT_OUTPUT_FILENAME}).",
  )
  parser.add_argument(
      "--output-python",
      help="Path of the vcf_deployer config (default: "
      f"<output-dir>/{export_deployment_config.DEFAULT_PYTHON_OUTPUT_FILENAME}).",
  )

  overrides = parser.add_argument_group("overrides (only needed when discovery cannot decide)")
  overrides.add_argument("--zone", help="Zone of the ESXi hosts, if they span several zones.")
  overrides.add_argument("--prefix", help="Appliance forwarding rule prefix, e.g. 'vcf' for 'vcf-sddcm-fr'.")
  overrides.add_argument("--domain", help="DNS domain, if several private zones are bound to the VPC.")
  overrides.add_argument("--vmotion-subnet", help="Name of the vMotion subnet.")
  overrides.add_argument("--vsan-subnet", help="Name of the vSAN subnet.")
  overrides.add_argument("--nsx-tep-subnet", help="Name of the NSX TEP subnet.")
  overrides.add_argument("--nsx-tep-pool", type=parse_ip_range, help="NSX host TEP IP pool as START-END.")
  overrides.add_argument("--version", help="VCF version, e.g. 9.1.1.0.")
  parser.add_argument("--verbose", action="store_true", help="Log every gcloud command.")
  return parser.parse_args(argv)


def get_default_project() -> Optional[str]:
  try:
    result = subprocess.run(
        ["gcloud", "config", "get-value", "project"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, text=True,
        timeout=GCLOUD_TIMEOUT_SECONDS,
    )
  except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
    return None
  project = result.stdout.strip()
  return project if project and project != "(unset)" else None


def main(argv: Optional[Sequence[str]] = None) -> int:
  args = parse_args(argv)
  if args.verbose:
    logger.setLevel(logging.DEBUG)

  project = args.project_id or get_default_project()
  if not project:
    logger.error("No project given. Pass --project-id or run 'gcloud config set project'.")
    return 1

  opts = Options(
      zone=args.zone,
      prefix=args.prefix,
      domain=args.domain,
      vmotion_subnet=args.vmotion_subnet,
      vsan_subnet=args.vsan_subnet,
      nsx_tep_subnet=args.nsx_tep_subnet,
      nsx_tep_pool=args.nsx_tep_pool,
      version=args.version,
  )

  try:
    snapshot = collect_snapshot(project, basename(args.vpc_network), args.zone)
    topo = discover(snapshot, opts)
  except (GcloudError, DiscoveryError) as e:
    logger.error("%s", e)
    return 1

  logger.info("Discovered environment:\n%s", summarize(topo))
  for warning in topo.warnings:
    logger.warning("%s", warning)

  mgmt_config = export_deployment_config.reorder_object(build_management_config(topo), "__root_mgmt__")
  python_config = export_deployment_config.reorder_object(build_python_config(topo), "__root_python__")

  mgmt_path = args.output_mgmt or os.path.join(
      args.output_dir, export_deployment_config.DEFAULT_MGMT_OUTPUT_FILENAME
  )
  python_path = args.output_python or os.path.join(
      args.output_dir, export_deployment_config.DEFAULT_PYTHON_OUTPUT_FILENAME
  )
  export_deployment_config.write_json_output(mgmt_config, mgmt_path)
  export_deployment_config.write_json_output(python_config, python_path)
  logger.info(
      "Fill in the '<user_should_input...>' placeholders (passwords, SSL thumbprints, "
      "offline depot CIDR) before using the files."
  )
  logger.info(
      "To fetch ESXi SSL thumbprints, run on the jumpbox:\n%s",
      format_thumbprint_command(project, basename(args.vpc_network)),
  )
  return 0


if __name__ == "__main__":
  sys.exit(main())
