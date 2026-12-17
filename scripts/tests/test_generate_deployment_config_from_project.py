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

"""Unit tests for generate_deployment_config_from_project.py.

The tests build a fake console-style project snapshot (no gcloud calls) and
check discovery and the generated configuration.
"""

import copy
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

# Ensure scripts root directory is in sys.path
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, SCRIPTS_DIR)

import generate_deployment_config_from_project as gen

PROJECT = "test-project"
VPC = "vcf-nw"
ZONE = "us-east4-c"
REGION = "us-east4"
DOMAIN = "vcf.test"
PREFIX = "vcf"
COMPUTE = "https://www.googleapis.com/compute/v1"
IMAGE = f"{COMPUTE}/projects/smve-prod-public-images/global/images/esxi-9-1-1-25782009-v20261026"

SUBNETS = {
    "vcf-mgmt": ("10.0.0.0/24", "10.0.0.1"),
    "vcf-vmotion": ("10.0.1.0/24", "10.0.1.1"),
    "vcf-vsan": ("10.0.2.0/24", "10.0.2.1"),
    "vcf-nsx-tep": ("10.0.3.0/24", "10.0.3.1"),
    "vcf-dns": ("10.0.100.0/29", "10.0.100.1"),
}

# Management-subnet appliance IPs. vsrt01-12 use 10.0.0.51-62 (contiguous).
MGMT_APPLIANCE_IPS = {
    "sddc": "10.0.0.10",
    "sddcm": "10.0.0.11",
    "vc01": "10.0.0.12",
    "nsx01": "10.0.0.13",
    "nsx02": "10.0.0.14",
    "nsx03": "10.0.0.15",
    "nsx04": "10.0.0.16",
    "ops01": "10.0.0.17",
    "ops02": "10.0.0.18",
    "ops03": "10.0.0.19",
    "collector": "10.0.0.20",
    "license": "10.0.0.21",
    "vsp01": "10.0.0.22",
    "fleetlcm": "10.0.0.23",
    "shared01": "10.0.0.24",
    "vidb": "10.0.0.25",
    "nsx-edge01": "10.0.0.26",
    "nsx-edge02": "10.0.0.27",
}
MGMT_APPLIANCE_IPS.update({f"vsrt{i:02d}": f"10.0.0.{50 + i}" for i in range(1, 13)})
TEP_APPLIANCE_IPS = {
    "nsx-uplink-vip": "10.0.3.20",
    "nsx-uplink-edge01": "10.0.3.21",
    "nsx-uplink-edge02": "10.0.3.22",
    "nsx-tep-edge01": "10.0.3.23",
    "nsx-tep-edge02": "10.0.3.24",
}


def subnet_url(name, region=REGION):
  return f"{COMPUTE}/projects/{PROJECT}/regions/{region}/subnetworks/{name}"


# Host subnets are L2 (ARP broadcast) subnets, like the ones the console creates.
L2_SUBNETS = {"vcf-mgmt", "vcf-vmotion", "vcf-vsan", "vcf-nsx-tep"}


def make_subnet(name, cidr, gateway, region=REGION, l2=None):
  subnet = {
      "name": name,
      "ipCidrRange": cidr,
      "gatewayAddress": gateway,
      "region": f"{COMPUTE}/projects/{PROJECT}/regions/{region}",
      "selfLink": subnet_url(name, region),
  }
  if (name in L2_SUBNETS) if l2 is None else l2:
    subnet["resolveSubnetMask"] = "ARP_BROADCAST_PRIMARY_RANGE_WITH_LEARNING"
  return subnet


def make_instance(index, mgmt_ip, vmotion_ip, vsan_ip, tep_ip, vsan_first=False):
  """Builds a console-style bare-metal instance with 3 VLAN NICs."""
  name = f"vcf-node-{index}"
  vlan_nics = [
      {"name": "nic0.2", "subnetwork": subnet_url("vcf-vmotion"), "networkIP": vmotion_ip, "vlan": 2},
      {"name": "nic0.3", "subnetwork": subnet_url("vcf-vsan"), "networkIP": vsan_ip, "vlan": 3},
      {"name": "nic0.4", "subnetwork": subnet_url("vcf-nsx-tep"), "networkIP": tep_ip, "vlan": 4},
  ]
  if vsan_first:
    vlan_nics[0], vlan_nics[1] = vlan_nics[1], vlan_nics[0]
  return {
      "name": name,
      "hostname": f"{name}.{DOMAIN}",
      "zone": f"{COMPUTE}/projects/{PROJECT}/zones/{ZONE}",
      "machineType": f"{COMPUTE}/projects/{PROJECT}/zones/{ZONE}/machineTypes/z3-highmem-192-highlssd-metal",
      "labels": {"gcve-node": "true"},
      "networkInterfaces": [
          {"name": "nic0", "subnetwork": subnet_url("vcf-mgmt"), "networkIP": mgmt_ip, "nicType": "IDPF"}
      ] + vlan_nics,
      "disks": [{"boot": True, "source": f"{COMPUTE}/projects/{PROJECT}/zones/{ZONE}/disks/{name}"}],
  }


def make_fr(key, ip, subnet, prefix=PREFIX):
  name = f"{prefix}-{key}-fr" if prefix else f"{key}-fr"
  return {
      "name": name,
      "IPAddress": ip,
      "subnetwork": subnet_url(subnet),
      "region": f"{COMPUTE}/projects/{PROJECT}/regions/{REGION}",
      "selfLink": f"{COMPUTE}/projects/{PROJECT}/regions/{REGION}/forwardingRules/{name}",
      "loadBalancingScheme": "INTERNAL",
  }


def a_record(label, ip):
  return {"name": f"{label}.{DOMAIN}.", "type": "A", "rrdatas": [ip]}


def make_snapshot():
  """A 4-node HA console deployment with DNS records from vcf_cloud_dns_sync.py."""
  # Node index -> last octet. node-2 has the highest IPs on purpose so host
  # order (by vMotion IP) differs from name order.
  octets = {1: 2, 2: 5, 3: 3, 4: 4}
  instances = [
      make_instance(i, f"10.0.0.{o}", f"10.0.1.{o}", f"10.0.2.{o}", f"10.0.3.{o}")
      for i, o in octets.items()
  ]
  instances.append({
      "name": "jumpbox",
      "zone": f"{COMPUTE}/projects/{PROJECT}/zones/{ZONE}",
      "machineType": f"{COMPUTE}/projects/{PROJECT}/zones/{ZONE}/machineTypes/e2-medium",
      "networkInterfaces": [{"name": "nic0", "subnetwork": subnet_url("vcf-dns"), "networkIP": "10.0.100.3"}],
  })
  frs = [make_fr(k, ip, "vcf-mgmt") for k, ip in MGMT_APPLIANCE_IPS.items()]
  frs += [make_fr(k, ip, "vcf-nsx-tep") for k, ip in TEP_APPLIANCE_IPS.items()]
  records = [
      {"name": f"{DOMAIN}.", "type": "NS", "rrdatas": ["ns-gcp-private.googledomains.com."]},
  ]
  records += [a_record(f"{PREFIX}-{k}", ip) for k, ip in MGMT_APPLIANCE_IPS.items()]
  records += [a_record(f"vcf-node-{i}", f"10.0.0.{o}") for i, o in octets.items()]
  zones = [
      {
          "name": "vcf-nw-forward-zone",
          "dnsName": f"{DOMAIN}.",
          "visibility": "private",
          "privateVisibilityConfig": {"networks": [{"networkUrl": f"{COMPUTE}/projects/{PROJECT}/global/networks/{VPC}"}]},
      },
      {
          "name": "offline-depot-zone",
          "dnsName": f"{REGION}.selfmanagedvmwareengine.goog.",
          "visibility": "private",
          "privateVisibilityConfig": {"networks": [{"networkUrl": f"{COMPUTE}/projects/{PROJECT}/global/networks/{VPC}"}]},
      },
  ]
  resolvers = [
      {"name": "dns-forwarding-mgmt", "address": "10.0.0.200", "purpose": "DNS_RESOLVER", "subnetwork": subnet_url("vcf-mgmt")},
      {"name": "dns-forwarding-dns", "address": "10.0.100.2", "purpose": "DNS_RESOLVER", "subnetwork": subnet_url("vcf-dns")},
      {"name": "dns-forwarding-tep", "address": "10.0.3.200", "purpose": "DNS_RESOLVER", "subnetwork": subnet_url("vcf-nsx-tep")},
      {"name": "dns-forwarding-other", "address": "172.16.0.2", "purpose": "DNS_RESOLVER", "subnetwork": subnet_url("other-vpc-subnet")},
  ]
  return gen.ProjectSnapshot(
      project=PROJECT,
      vpc_network=VPC,
      instances=instances,
      subnets=[make_subnet(n, c, g) for n, (c, g) in SUBNETS.items()],
      forwarding_rules=frs,
      managed_zones=zones,
      record_sets={"vcf-nw-forward-zone": records},
      dns_resolver_addresses=resolvers,
      boot_images={"vcf-node-1": IMAGE},
  )


def remove_frs(snap, keys):
  names = {f"{PREFIX}-{k}-fr" for k in keys}
  snap.forwarding_rules = [fr for fr in snap.forwarding_rules if fr["name"] not in names]


def set_fr_ip(snap, key, ip):
  for fr in snap.forwarding_rules:
    if fr["name"] == f"{PREFIX}-{key}-fr":
      fr["IPAddress"] = ip


class TestHelpers(unittest.TestCase):
  """Tests for pure helper functions."""

  def test_split_forwarding_rule_name_prefixed(self):
    self.assertEqual(gen.split_forwarding_rule_name("vcf-sddcm-fr"), ("vcf", "sddcm"))
    self.assertEqual(gen.split_forwarding_rule_name("my-env-vsrt07-fr"), ("my-env", "vsrt07"))

  def test_split_forwarding_rule_name_prefers_longest_key(self):
    self.assertEqual(gen.split_forwarding_rule_name("vcf-nsx-tep-edge01-fr"), ("vcf", "nsx-tep-edge01"))
    self.assertEqual(gen.split_forwarding_rule_name("vcf-nsx-uplink-vip-fr"), ("vcf", "nsx-uplink-vip"))

  def test_split_forwarding_rule_name_ignores_unused_appliances(self):
    # Appliances the deployment JSON doesn't need (and the old 'sddc' installer
    # rule) are ignored, so they can't cause duplicate or prefix errors.
    for name in ("vcf-sddc-fr", "vcf-nsx-edge01-fr", "vcf-auto-vip-fr", "vcf-auto-node01-fr"):
      self.assertIsNone(gen.split_forwarding_rule_name(name), name)

  def test_split_forwarding_rule_name_unprefixed(self):
    self.assertEqual(gen.split_forwarding_rule_name("vc01-fr"), ("", "vc01"))

  def test_split_forwarding_rule_name_unknown(self):
    self.assertIsNone(gen.split_forwarding_rule_name("offline-depot-psc-ep-us-east4"))
    self.assertIsNone(gen.split_forwarding_rule_name("vcf-random-fr"))
    self.assertIsNone(gen.split_forwarding_rule_name("vcf-sddcm-lb"))

  def test_version_from_image(self):
    self.assertEqual(gen.version_from_image(IMAGE), "9.1.1.0")
    self.assertEqual(gen.version_from_image("esxi-9-1-1-2-v20261026"), "9.1.1.2")
    self.assertEqual(
        gen.version_from_image("projects/smve-prod-public-images/global/images/family/astra-vcf-9-2-0"), "9.2.0.0"
    )
    self.assertIsNone(gen.version_from_image("debian-12"))

  def test_parse_ip_range(self):
    self.assertEqual(gen.parse_ip_range("10.0.0.1-10.0.0.12"), ("10.0.0.1", "10.0.0.12"))
    for bad in ("10.0.0.1", "10.0.0.9-10.0.0.1", "a-b"):
      with self.assertRaises(Exception):
        gen.parse_ip_range(bad)


class TestDiscoverHappyPath(unittest.TestCase):
  """Discovery and output for a standard HA console deployment."""

  def setUp(self):
    self.topo = gen.discover(make_snapshot(), gen.Options())
    self.mgmt = gen.build_management_config(self.topo)
    self.python = gen.build_python_config(self.topo)

  def test_topology_summary(self):
    self.assertEqual(self.topo.zone, ZONE)
    self.assertEqual(self.topo.region, REGION)
    self.assertEqual(self.topo.domain, DOMAIN)
    self.assertEqual(self.topo.prefix, PREFIX)
    self.assertEqual(self.topo.deployment_model, "HA")
    self.assertEqual(self.topo.version, "9.1.1.0")
    self.assertEqual(self.topo.warnings, [])

  def test_nameserver_prefers_non_host_subnet(self):
    self.assertEqual(self.mgmt["dnsSpec"]["nameservers"], ["10.0.100.2"])
    self.assertEqual(self.python["vcf_deployment_config"]["dns_server"], "10.0.100.2")

  def test_hosts_sorted_by_vmotion_ip(self):
    self.assertEqual(
        [h["hostname"] for h in self.mgmt["hostSpecs"]],
        [f"vcf-node-{i}.{DOMAIN}" for i in (1, 3, 4, 2)],
    )
    self.assertEqual(self.mgmt["hostSpecs"][0]["sslThumbprint"], gen.PLACEHOLDER)

  def test_network_specs(self):
    specs = {s["networkType"]: s for s in self.mgmt["networkSpecs"]}
    self.assertEqual(list(specs), ["MANAGEMENT", "VMOTION", "VSAN"])
    self.assertEqual(self.mgmt["dvsSpecs"][0]["networks"], ["MANAGEMENT", "VMOTION", "VSAN"])
    self.assertEqual(specs["MANAGEMENT"]["subnet"], "10.0.0.0/24")
    self.assertEqual(specs["MANAGEMENT"]["vlanId"], 0)
    self.assertNotIn("includeIpAddress", specs["MANAGEMENT"])
    self.assertNotIn("includeIpAddressRanges", specs["MANAGEMENT"])
    self.assertEqual(specs["VMOTION"]["vlanId"], 2)
    self.assertEqual(
        specs["VMOTION"]["includeIpAddressRanges"],
        [{"startIpAddress": "10.0.1.2", "endIpAddress": "10.0.1.5"}],
    )
    self.assertNotIn("includeIpAddress", specs["VMOTION"])
    self.assertEqual(specs["VSAN"]["vlanId"], 3)
    self.assertEqual(specs["VSAN"]["gateway"], "10.0.2.1")
    self.assertEqual(
        specs["VSAN"]["includeIpAddressRanges"],
        [{"startIpAddress": "10.0.2.2", "endIpAddress": "10.0.2.5"}],
    )
    self.assertNotIn("includeIpAddress", specs["VSAN"])

  def test_default_sizes_and_options(self):
    self.assertTrue(self.mgmt["ceipEnabled"])
    self.assertEqual(self.mgmt["vcenterSpec"]["vmSize"], "small")
    self.assertEqual(self.mgmt["vcenterSpec"]["ssoDomain"], "vsphere.local")
    self.assertEqual(self.mgmt["nsxtSpec"]["nsxtManagerSize"], "medium")
    self.assertEqual(self.mgmt["sddcManagerSpec"]["sslThumbprint"], "")
    self.assertNotIn("managementPoolName", self.mgmt)
    self.assertEqual(self.mgmt["vspClusterSpec"]["size"], "small_ha")
    self.assertEqual(self.mgmt["vidbSpec"]["size"], "small")
    self.assertEqual(self.mgmt["vcfOperationsSpec"]["applianceSize"], "medium")
    self.assertEqual(self.mgmt["vcfOperationsSpec"]["adminUserPassword"], gen.PLACEHOLDER)
    self.assertEqual(self.mgmt["vcfOperationsCollectorSpec"]["applianceSize"], "small")
    for spec_key in (
        "fleetLcmSpec",
        "sddcLcmSpec",
        "fleetDepotSpec",
        "telemetryAcceptorSpec",
        "saltSpec",
        "saltRaasSpec",
    ):
      self.assertNotIn("size", self.mgmt[spec_key])
    for empty_key in ("fleetDepotSpec", "telemetryAcceptorSpec", "saltSpec", "saltRaasSpec"):
      self.assertEqual(self.mgmt[empty_key], {})

  def test_appliance_fqdns_come_from_dns(self):
    self.assertEqual(self.mgmt["vcenterSpec"]["vcenterHostname"], f"vcf-vc01.{DOMAIN}")
    self.assertEqual(self.mgmt["sddcManagerSpec"]["hostname"], f"vcf-sddcm.{DOMAIN}")
    self.assertEqual(self.mgmt["nsxtSpec"]["vipFqdn"], f"vcf-nsx01.{DOMAIN}")
    self.assertEqual(
        [m["hostname"] for m in self.mgmt["nsxtSpec"]["nsxtManagers"]],
        [f"vcf-nsx02.{DOMAIN}", f"vcf-nsx03.{DOMAIN}", f"vcf-nsx04.{DOMAIN}"],
    )
    self.assertEqual(
        [(n["hostname"], n["type"]) for n in self.mgmt["vcfOperationsSpec"]["nodes"]],
        [(f"vcf-ops01.{DOMAIN}", "master"), (f"vcf-ops02.{DOMAIN}", "replica"), (f"vcf-ops03.{DOMAIN}", "data")],
    )
    self.assertEqual(self.mgmt["vspClusterSpec"]["platformFqdn"], f"vcf-vsp01.{DOMAIN}")

  def test_ip_pools(self):
    self.assertEqual(
        self.mgmt["vspClusterSpec"]["ipv4Pool"]["ipRange"],
        {"startIpAddress": "10.0.0.51", "endIpAddress": "10.0.0.62"},
    )
    tep = self.mgmt["nsxtSpec"]["ipAddressPoolSpec"]["subnets"][0]
    self.assertEqual(tep["cidr"], "10.0.3.0/24")
    # Default TEP pool rule: lowest host TEP IP to that + 2 * hosts.
    self.assertEqual(tep["ipAddressPoolRanges"], [{"start": "10.0.3.2", "end": "10.0.3.10"}])
    self.assertEqual(self.mgmt["nsxtSpec"]["transportVlanId"], 4)

  def test_default_constants(self):
    self.assertEqual(self.mgmt["ntpServers"], ["169.254.169.254"])
    self.assertEqual(self.mgmt["datastoreSpec"]["vsanSpec"]["esaConfig"], {"enabled": True, "skipHclAutoDiskClaim": True})
    self.assertEqual(self.mgmt["dvsSpecs"][0]["vmnicsToUplinks"], [{"id": "vmnic0", "uplink": "uplink0"}])

  def test_no_password_values_are_written(self):
    # Every password field is written as a placeholder, including VCF Operations
    # root passwords.
    self.assertEqual(
        {n["rootUserPassword"] for n in self.mgmt["vcfOperationsSpec"]["nodes"]}, {gen.PLACEHOLDER}
    )
    self.assertEqual({h["credentials"]["password"] for h in self.mgmt["hostSpecs"]}, {gen.PLACEHOLDER})
    self.assertTrue(self.mgmt["sddcManagerSpec"]["localUserPassword"].startswith(gen.PLACEHOLDER[:-1]))

  def test_python_config(self):
    self.assertEqual(self.python["project"], PROJECT)
    self.assertEqual(self.python["zone"], ZONE)
    self.assertEqual(self.python["gce_nodes"], ["vcf-node-1", "vcf-node-2", "vcf-node-3", "vcf-node-4"])
    cfg = self.python["vcf_deployment_config"]
    self.assertEqual(cfg["target_gce_node"], "vcf-node-1")
    self.assertEqual(
        cfg["vcf_installer_ip_source"],
        f"projects/{PROJECT}/regions/{REGION}/forwardingRules/vcf-sddcm-fr",
    )
    self.assertEqual(cfg["vcf_installer_fqdn"], f"vcf-sddcm.{DOMAIN}")

  def test_field_order_matches_export_script(self):
    ordered = gen.export_deployment_config.reorder_object(self.mgmt, "__root_mgmt__")
    expected = [
        k for k in gen.export_deployment_config.FIELD_ORDERS["__root_mgmt__"] if k in self.mgmt
    ]
    self.assertEqual(list(ordered), expected)
    self.assertEqual(set(self.mgmt), set(expected))


class TestDiscoverVariants(unittest.TestCase):
  """Discovery for other console and toolkit layouts."""

  def test_simple_model(self):
    snap = make_snapshot()
    remove_frs(snap, gen.HA_ONLY_APPLIANCE_KEYS)
    topo = gen.discover(snap, gen.Options())
    mgmt = gen.build_management_config(topo)
    self.assertEqual(topo.deployment_model, "SIMPLE")
    self.assertEqual([m["hostname"] for m in mgmt["nsxtSpec"]["nsxtManagers"]], [f"vcf-nsx02.{DOMAIN}"])
    self.assertEqual(
        [(n["hostname"], n["type"]) for n in mgmt["vcfOperationsSpec"]["nodes"]],
        [(f"vcf-ops01.{DOMAIN}", "master")],
    )
    self.assertEqual(mgmt["vspClusterSpec"]["size"], "small")

  def test_unprefixed_dns_records(self):
    snap = make_snapshot()
    records = snap.record_sets["vcf-nw-forward-zone"]
    for r in records:
      r["name"] = r["name"].replace(f"{PREFIX}-", "", 1) if r["name"].startswith(f"{PREFIX}-") else r["name"]
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.fqdn("vc01"), f"vc01.{DOMAIN}")

  def test_vsan_nic_listed_first_uses_subnet_names(self):
    snap = make_snapshot()
    for inst in snap.instances:
      if inst["name"].startswith("vcf-node-"):
        nics = inst["networkInterfaces"]
        nics[1], nics[2] = nics[2], nics[1]
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.role_subnets[gen.ROLE_VMOTION].name, "vcf-vmotion")
    self.assertEqual(topo.role_subnets[gen.ROLE_VSAN].name, "vcf-vsan")
    self.assertEqual(topo.warnings, [])

  def _rename_subnets(self, snap, mapping):
    for inst in snap.instances:
      for nic in inst["networkInterfaces"]:
        old = gen.basename(nic["subnetwork"])
        if old in mapping:
          nic["subnetwork"] = subnet_url(mapping[old])
    for s in snap.subnets:
      s["name"] = mapping.get(s["name"], s["name"])
      s["selfLink"] = subnet_url(s["name"])
    for fr in snap.forwarding_rules:
      old = gen.basename(fr["subnetwork"])
      fr["subnetwork"] = subnet_url(mapping.get(old, old))
    for a in snap.dns_resolver_addresses:
      old = gen.basename(a["subnetwork"])
      a["subnetwork"] = subnet_url(mapping.get(old, old))

  def test_unhinted_subnet_names_fall_back_to_console_order(self):
    snap = make_snapshot()
    self._rename_subnets(snap, {"vcf-vmotion": "net-a", "vcf-vsan": "net-b", "vcf-nsx-tep": "net-c"})
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.role_subnets[gen.ROLE_VMOTION].name, "net-a")
    self.assertEqual(topo.role_subnets[gen.ROLE_VSAN].name, "net-b")
    # TEP subnet is taken from the NSX edge forwarding rules, not guessed.
    self.assertEqual(topo.role_subnets[gen.ROLE_NSX_TEP].name, "net-c")
    self.assertEqual(len(topo.warnings), 2)

  def test_subnet_overrides(self):
    snap = make_snapshot()
    self._rename_subnets(snap, {"vcf-vmotion": "net-a", "vcf-vsan": "net-b", "vcf-nsx-tep": "net-c"})
    topo = gen.discover(snap, gen.Options(vmotion_subnet="net-b", vsan_subnet="net-a"))
    self.assertEqual(topo.role_subnets[gen.ROLE_VMOTION].name, "net-b")
    self.assertEqual(topo.vlans[gen.ROLE_VMOTION], 3)
    self.assertEqual(topo.warnings, [])

  def test_nameserver_never_uses_l2_subnet(self):
    # Only the forwarders on L2 host subnets are left: inbound forwarding doesn't
    # work from those, so no nameserver is chosen.
    snap = make_snapshot()
    snap.dns_resolver_addresses = [a for a in snap.dns_resolver_addresses if a["name"] != "dns-forwarding-dns"]
    topo = gen.discover(snap, gen.Options())
    self.assertIsNone(topo.nameserver)
    self.assertTrue(any("non-L2" in w for w in topo.warnings))

  def test_nameserver_falls_back_to_offline_depot_subnet(self):
    snap = make_snapshot()
    snap.subnets.append(make_subnet("offline-depot-subnet-us-east4", "10.2.100.0/29", "10.2.100.1"))
    snap.dns_resolver_addresses = [a for a in snap.dns_resolver_addresses if a["name"] != "dns-forwarding-dns"]
    snap.dns_resolver_addresses.append({
        "name": "dns-forwarding-depot", "address": "10.2.100.3", "purpose": "DNS_RESOLVER",
        "subnetwork": subnet_url("offline-depot-subnet-us-east4"),
    })
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.nameserver, "10.2.100.3")

  def test_nameserver_ignores_same_named_subnet_in_other_region(self):
    snap = make_snapshot()
    snap.dns_resolver_addresses = [{
        "name": "dns-forwarding-west", "address": "192.168.99.2", "purpose": "DNS_RESOLVER",
        "subnetwork": subnet_url("vcf-dns", "us-west1"),
    }] + snap.dns_resolver_addresses
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.nameserver, "10.0.100.2")

  def test_no_nameserver_leaves_placeholder(self):
    snap = make_snapshot()
    snap.dns_resolver_addresses = []
    topo = gen.discover(snap, gen.Options())
    self.assertIsNone(topo.nameserver)
    self.assertEqual(gen.build_management_config(topo)["dnsSpec"]["nameservers"], [gen.PLACEHOLDER])
    self.assertTrue(any("inbound forwarder" in w for w in topo.warnings))

  def test_unknown_image_leaves_version_placeholder(self):
    snap = make_snapshot()
    snap.boot_images = {}
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(gen.build_management_config(topo)["version"], gen.PLACEHOLDER)
    topo = gen.discover(snap, gen.Options(version="9.1.1.0"))
    self.assertEqual(topo.version, "9.1.1.0")

  def test_vsan_order_mismatch_warns(self):
    snap = make_snapshot()
    nodes = [i for i in snap.instances if i["name"].startswith("vcf-node-")]
    vsan = [n for n in nodes[0]["networkInterfaces"] if n.get("vlan") == 3][0]
    other = [n for n in nodes[1]["networkInterfaces"] if n.get("vlan") == 3][0]
    vsan["networkIP"], other["networkIP"] = other["networkIP"], vsan["networkIP"]
    topo = gen.discover(snap, gen.Options())
    self.assertTrue(any("vSAN IPs are not in the same order" in w for w in topo.warnings))

  def test_non_contiguous_vmotion_and_vsan_ips_use_include_list_and_warn(self):
    snap = make_snapshot()
    # Give vcf-node-2 (highest vMotion/vSAN IP) a gap on both VLAN 2 and VLAN 3.
    node2 = [i for i in snap.instances if i["name"] == "vcf-node-2"][0]
    for nic in node2["networkInterfaces"]:
      if nic.get("vlan") == 2:
        nic["networkIP"] = "10.0.1.10"
      elif nic.get("vlan") == 3:
        nic["networkIP"] = "10.0.2.10"
    topo = gen.discover(snap, gen.Options())
    mgmt = gen.build_management_config(topo)
    specs = {s["networkType"]: s for s in mgmt["networkSpecs"]}
    self.assertEqual(specs["VMOTION"]["includeIpAddress"], ["10.0.1.2", "10.0.1.3", "10.0.1.4", "10.0.1.10"])
    self.assertNotIn("includeIpAddressRanges", specs["VMOTION"])
    self.assertEqual(specs["VSAN"]["includeIpAddress"], ["10.0.2.2", "10.0.2.3", "10.0.2.4", "10.0.2.10"])
    self.assertNotIn("includeIpAddressRanges", specs["VSAN"])
    self.assertTrue(any("vMotion host IPs are not contiguous" in w and "wizard" in w for w in topo.warnings))
    self.assertTrue(any("vSAN host IPs are not contiguous" in w and "wizard" in w for w in topo.warnings))

  def test_mixed_contiguous_vmotion_and_non_contiguous_vsan(self):
    snap = make_snapshot()
    node2 = [i for i in snap.instances if i["name"] == "vcf-node-2"][0]
    for nic in node2["networkInterfaces"]:
      if nic.get("vlan") == 3:
        nic["networkIP"] = "10.0.2.10"
    topo = gen.discover(snap, gen.Options())
    mgmt = gen.build_management_config(topo)
    specs = {s["networkType"]: s for s in mgmt["networkSpecs"]}
    self.assertEqual(
        specs["VMOTION"]["includeIpAddressRanges"],
        [{"startIpAddress": "10.0.1.2", "endIpAddress": "10.0.1.5"}],
    )
    self.assertNotIn("includeIpAddress", specs["VMOTION"])
    self.assertEqual(specs["VSAN"]["includeIpAddress"], ["10.0.2.2", "10.0.2.3", "10.0.2.4", "10.0.2.10"])
    self.assertNotIn("includeIpAddressRanges", specs["VSAN"])
    self.assertFalse(any("vMotion host IPs are not contiguous" in w for w in topo.warnings))
    self.assertTrue(any("vSAN host IPs are not contiguous" in w and "wizard" in w for w in topo.warnings))

  def test_is_contiguous_ips_helper(self):
    self.assertFalse(gen.is_contiguous_ips([]))
    self.assertTrue(gen.is_contiguous_ips(["10.0.1.2"]))
    self.assertTrue(gen.is_contiguous_ips(["10.0.1.2", "10.0.1.3", "10.0.1.4"]))
    self.assertFalse(gen.is_contiguous_ips(["10.0.1.2", "10.0.1.4"]))
    self.assertFalse(gen.is_contiguous_ips(["10.0.1.2", "10.0.1.2", "10.0.1.4"]))

  def test_tep_order_mismatch_warns(self):
    snap = make_snapshot()
    nodes = [i for i in snap.instances if i["name"].startswith("vcf-node-")]
    tep = [n for n in nodes[0]["networkInterfaces"] if n.get("vlan") == 4][0]
    other = [n for n in nodes[1]["networkInterfaces"] if n.get("vlan") == 4][0]
    tep["networkIP"], other["networkIP"] = other["networkIP"], tep["networkIP"]
    topo = gen.discover(snap, gen.Options())
    self.assertTrue(any("NSX TEP IPs are not in the same order" in w for w in topo.warnings))

  def test_other_prefix_is_ignored_when_only_one_full_set(self):
    snap = make_snapshot()
    snap.forwarding_rules.append(make_fr("vc01", "10.0.0.99", "vcf-mgmt", prefix="old"))
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.prefix, PREFIX)


class TestDiscoverErrors(unittest.TestCase):
  """Discovery must stop with a clear message instead of writing a bad file."""

  def assertProblem(self, snap, text, opts=None):
    with self.assertRaises(gen.DiscoveryError) as ctx:
      gen.discover(snap, opts or gen.Options())
    self.assertTrue(
        any(text in p for p in ctx.exception.problems),
        f"'{text}' not in {ctx.exception.problems}",
    )

  def test_no_hosts(self):
    snap = make_snapshot()
    snap.instances = [i for i in snap.instances if not i["name"].startswith("vcf-node-")]
    self.assertProblem(snap, "No z3 bare-metal ESXi instances")

  def test_non_metal_z3_is_not_a_host(self):
    snap = make_snapshot()
    for inst in snap.instances:
      inst["machineType"] = inst["machineType"].replace("z3-highmem-192-highlssd-metal", "z3-highmem-8-highlssd")
    self.assertProblem(snap, "No z3 bare-metal ESXi instances")

  def test_missing_required_forwarding_rule(self):
    snap = make_snapshot()
    remove_frs(snap, ["vidb", "vsrt05"])
    self.assertProblem(snap, "vcf-vidb-fr, vcf-vsrt05-fr")

  def test_partial_ha(self):
    snap = make_snapshot()
    remove_frs(snap, ["ops03"])
    self.assertProblem(snap, "Some but not all HA appliances exist")

  def test_missing_dns_record(self):
    snap = make_snapshot()
    records = snap.record_sets["vcf-nw-forward-zone"]
    snap.record_sets["vcf-nw-forward-zone"] = [r for r in records if not r["name"].startswith("vcf-vc01.")]
    self.assertProblem(snap, "vcf-vc01-fr (10.0.0.12)")
    self.assertProblem(snap, "vcf_cloud_dns_sync.py")

  def test_missing_dns_zone(self):
    snap = make_snapshot()
    snap.managed_zones = snap.managed_zones[1:]
    self.assertProblem(snap, "No private forward Cloud DNS zone")

  def test_non_contiguous_vsrt_uses_address_list(self):
    snap = make_snapshot()
    set_fr_ip(snap, "vsrt07", "10.0.0.90")
    topo = gen.discover(snap, gen.Options())
    self.assertIsNone(topo.vsp_range)
    self.assertEqual(topo.warnings, [])
    pool = gen.build_management_config(topo)["vspClusterSpec"]["ipv4Pool"]
    expected = [f"10.0.0.{50 + i}" for i in range(1, 13) if i != 7] + ["10.0.0.90"]
    self.assertEqual(pool, {"addresses": expected})

  def test_duplicate_vsrt_ip(self):
    snap = make_snapshot()
    set_fr_ip(snap, "vsrt07", "10.0.0.51")
    self.assertProblem(snap, "share IPs")

  def test_tep_pool_allows_console_edge_ips(self):
    # Console default: edge/uplink forwarding rules get the IPs right after the
    # hosts. The default TEP pool rule still applies (a bring-up with this
    # overlap succeeded).
    snap = make_snapshot()
    for i, key in enumerate(TEP_APPLIANCE_IPS):
      set_fr_ip(snap, key, f"10.0.3.{6 + i}")
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.nsx_tep_pool, ("10.0.3.2", "10.0.3.10"))
    self.assertEqual(topo.warnings, [])

  def test_tep_pool_override_checks(self):
    snap = make_snapshot()
    topo = gen.discover(snap, gen.Options(nsx_tep_pool=("10.0.3.2", "10.0.3.12")))
    self.assertEqual(topo.nsx_tep_pool, ("10.0.3.2", "10.0.3.12"))
    self.assertEqual(topo.warnings, [])
    topo = gen.discover(snap, gen.Options(nsx_tep_pool=("10.0.3.100", "10.0.3.104")))
    self.assertEqual(topo.nsx_tep_pool, ("10.0.3.100", "10.0.3.104"))
    self.assertTrue(any("does not include the hosts' TEP NIC IPs" in w for w in topo.warnings))
    self.assertTrue(any("smaller than 8" in w for w in topo.warnings))

  def test_tep_pool_outside_subnet(self):
    self.assertProblem(make_snapshot(), "outside the usable range", gen.Options(nsx_tep_pool=("10.0.4.1", "10.0.4.9")))

  def test_tep_pool_cannot_reach_broadcast(self):
    # Host TEPs at .248-.251 of a /24: the default rule gives .248 to .256, past
    # the last usable address (.253).
    snap = make_snapshot()
    for inst in snap.instances:
      for nic in inst["networkInterfaces"]:
        if nic.get("vlan") == 4:
          nic["networkIP"] = "10.0.3." + str(246 + int(nic["networkIP"].split(".")[-1]))
    self.assertProblem(snap, "outside the usable range")

  def test_tep_pool_small_cluster_warns(self):
    snap = make_snapshot()
    snap.instances = [i for i in snap.instances if i["name"] != "vcf-node-2"]
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.nsx_tep_pool, ("10.0.3.2", "10.0.3.8"))
    self.assertTrue(any("has 7 IPs" in w for w in topo.warnings))

  def test_tep_pool_warns_when_host_tep_outside_default_range(self):
    snap = make_snapshot()
    node2 = next(i for i in snap.instances if i["name"] == "vcf-node-2")
    next(n for n in node2["networkInterfaces"] if n.get("vlan") == 4)["networkIP"] = "10.0.3.25"
    topo = gen.discover(snap, gen.Options())
    self.assertTrue(any("10.0.3.25" in w and "does not include" in w for w in topo.warnings))

  def test_several_prefixes(self):
    snap = make_snapshot()
    extra = copy.deepcopy([fr for fr in snap.forwarding_rules if fr["name"].startswith("vcf-")])
    for fr in extra:
      fr["name"] = "other-" + fr["name"][len("vcf-"):]
    snap.forwarding_rules += extra
    self.assertProblem(snap, "Pass --prefix")
    self.assertEqual(gen.discover(snap, gen.Options(prefix="vcf")).prefix, "vcf")

  def test_unknown_prefix(self):
    self.assertProblem(make_snapshot(), "No appliance forwarding rules use prefix", gen.Options(prefix="nope"))

  def test_single_prefix_missing_sddcm_names_the_rule(self):
    snap = make_snapshot()
    remove_frs(snap, ["sddcm"])
    self.assertProblem(snap, "Missing appliance forwarding rules: vcf-sddcm-fr")

  def test_several_prefixes_none_complete(self):
    snap = make_snapshot()
    remove_frs(snap, ["sddcm"])
    snap.forwarding_rules.append(make_fr("vc01", "10.0.0.99", "vcf-mgmt", prefix="old"))
    self.assertProblem(snap, "none has both sddcm-fr and vc01-fr")

  def test_bad_subnet_override(self):
    self.assertProblem(make_snapshot(), "is not attached", gen.Options(vsan_subnet="nope"))

  def test_duplicate_subnet_override(self):
    self.assertProblem(
        make_snapshot(), "more than one of", gen.Options(vmotion_subnet="vcf-vmotion", vsan_subnet="vcf-vmotion")
    )

  def test_ignores_resources_in_other_regions(self):
    snap = make_snapshot()
    snap.subnets.append(make_subnet("vcf-mgmt", "10.99.0.0/24", "10.99.0.1", region="us-central1"))
    other_fr = make_fr("sddcm", "10.99.0.11", "vcf-mgmt")
    other_fr["region"] = f"{COMPUTE}/projects/{PROJECT}/regions/us-central1"
    snap.forwarding_rules.append(other_fr)
    topo = gen.discover(snap, gen.Options(zone=ZONE))
    self.assertEqual(topo.mgmt_subnet.cidr, "10.0.0.0/24")
    self.assertEqual(topo.appliances["sddcm"].ip, "10.0.0.11")

  def test_forwarding_dns_zone_is_ignored(self):
    snap = make_snapshot()
    snap.managed_zones.append({
        "name": "corp-forwarding",
        "dnsName": "corp.example.",
        "visibility": "private",
        "forwardingConfig": {"targetNameServers": [{"ipv4Address": "10.10.10.10"}]},
        "privateVisibilityConfig": {"networks": [{"networkUrl": f"{COMPUTE}/projects/{PROJECT}/global/networks/{VPC}"}]},
    })
    topo = gen.discover(snap, gen.Options())
    self.assertEqual(topo.domain, DOMAIN)

  def test_domain_override_is_case_insensitive(self):
    topo = gen.discover(make_snapshot(), gen.Options(domain=DOMAIN.upper()))
    self.assertEqual(topo.domain, DOMAIN)

  def test_hosts_in_several_zones(self):
    snap = make_snapshot()
    snap.instances[0]["zone"] = f"{COMPUTE}/projects/{PROJECT}/zones/us-east4-a"
    self.assertProblem(snap, "Pass --zone")
    topo = gen.discover(snap, gen.Options(zone=ZONE))
    self.assertEqual(len(topo.hosts), 3)


class TestMain(unittest.TestCase):
  """End-to-end CLI run with gcloud reads mocked out."""

  def test_main_writes_both_files(self):
    with tempfile.TemporaryDirectory() as tmp, \
        mock.patch.object(gen, "collect_snapshot", autospec=True, return_value=make_snapshot()) as collect:
      rc = gen.main(["--project-id", PROJECT, "--vpc-network", VPC, "--output-dir", tmp])
      self.assertEqual(rc, 0)
      collect.assert_called_once_with(PROJECT, VPC, None)
      with open(os.path.join(tmp, "management_domain_deployment_input.json"), encoding="utf-8") as f:
        mgmt = json.load(f)
      with open(os.path.join(tmp, "python_scripts_input_config.json"), encoding="utf-8") as f:
        python = json.load(f)
    self.assertEqual(list(mgmt)[:3], ["version", "vcfInstanceName", "sddcId"])
    self.assertEqual(python["vcf_deployment_config"]["vcf_installer_fqdn"], f"vcf-sddcm.{DOMAIN}")

  def test_main_returns_error_on_discovery_problem(self):
    snap = make_snapshot()
    remove_frs(snap, ["sddcm"])
    with tempfile.TemporaryDirectory() as tmp, \
        mock.patch.object(gen, "collect_snapshot", autospec=True, return_value=snap):
      rc = gen.main(["--project-id", PROJECT, "--vpc-network", VPC, "--output-dir", tmp])
      self.assertEqual(rc, 1)
      self.assertEqual(os.listdir(tmp), [])

  def test_run_gcloud_times_out(self):
    with mock.patch.object(
        gen.subprocess, "run", autospec=True,
        side_effect=gen.subprocess.TimeoutExpired(cmd="gcloud", timeout=gen.GCLOUD_TIMEOUT_SECONDS),
    ) as run:
      with self.assertRaisesRegex(gen.GcloudError, "timed out"):
        gen.run_gcloud(["compute", "instances", "list"])
    self.assertEqual(run.call_args.kwargs["timeout"], gen.GCLOUD_TIMEOUT_SECONDS)

  def test_run_gcloud_reports_exit_code_and_stderr(self):
    error = gen.subprocess.CalledProcessError(returncode=2, cmd="gcloud", stderr="PERMISSION_DENIED\n")
    with mock.patch.object(gen.subprocess, "run", autospec=True, side_effect=error):
      with self.assertRaisesRegex(gen.GcloudError, r"exit code 2(.|\n)*PERMISSION_DENIED"):
        gen.run_gcloud(["compute", "instances", "list"])

  def test_collect_snapshot_only_reads(self):
    calls = []

    def fake_gcloud(args):
      calls.append(args)
      if args[:3] == ["compute", "instances", "list"]:
        return make_snapshot().instances
      if args[:3] == ["dns", "managed-zones", "list"]:
        return make_snapshot().managed_zones
      if args[:3] == ["compute", "disks", "describe"]:
        return {"sourceImage": IMAGE}
      return []

    with mock.patch.object(gen, "run_gcloud", autospec=True, side_effect=fake_gcloud):
      snap = gen.collect_snapshot(PROJECT, VPC)
    self.assertEqual(snap.boot_images, {"vcf-node-1": IMAGE})
    for args in calls:
      self.assertTrue(
          any(v in args for v in ("list", "describe")),
          f"non read-only gcloud call: {args}",
      )
    # Record sets are read only for the VPC's forward zone, not the depot zone.
    zones_read = [a for a in calls if a[:3] == ["dns", "record-sets", "list"]]
    self.assertEqual(len(zones_read), 1)
    self.assertIn("--zone=vcf-nw-forward-zone", zones_read[0])

  def test_collect_snapshot_reads_boot_image_in_requested_zone(self):
    instances = make_snapshot().instances
    instances[0]["zone"] = f"{COMPUTE}/projects/{PROJECT}/zones/us-east4-a"  # vcf-node-1
    disks_read = []

    def fake_gcloud(args):
      if args[:3] == ["compute", "instances", "list"]:
        return instances
      if args[:3] == ["compute", "disks", "describe"]:
        disks_read.append(args[3])
        return {"sourceImage": IMAGE}
      return []

    with mock.patch.object(gen, "run_gcloud", autospec=True, side_effect=fake_gcloud):
      snap = gen.collect_snapshot(PROJECT, VPC, ZONE)
    self.assertEqual(disks_read, ["vcf-node-2"])
    self.assertEqual(snap.boot_images, {"vcf-node-2": IMAGE})
    full = make_snapshot()
    full.instances = instances
    full.boot_images = snap.boot_images
    topo = gen.discover(full, gen.Options(zone=ZONE))
    self.assertEqual(topo.version, "9.1.1.0")

  def test_format_thumbprint_command(self):
    cmd = gen.format_thumbprint_command(PROJECT, VPC)
    self.assertIn(f"--project={PROJECT}", cmd)
    self.assertIn(f"networkInterfaces.network~/{VPC}$", cmd)
    self.assertIn("openssl x509 -fingerprint -sha256 -noout", cmd)


if __name__ == "__main__":
  unittest.main()
