"""ESXi interaction helper module.

Provides unified connection management and command execution wrapping VMware
pyVmomi (vSphere automation over port 443) and SSH (Paramiko/Netmiko supporting
standard ASCII and PAM keyboard-interactive authentication challenges).
"""

# pylint: disable=unused-argument

import logging
import re
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple
import warnings
from xml.etree import ElementTree
from xml.sax import saxutils

import constants
import models

try:
  import paramiko
except ImportError:
  paramiko = None

try:
  import requests
except ImportError:
  requests = None

try:
  import urllib3
except ImportError:
  urllib3 = None

try:
  from pyVim import connect
  from pyVmomi import vim
except ImportError:
  connect = None
  vim = None


logger = logging.getLogger(constants.DeployerDefaults.LOGGER_NAME)

_SOAP_ENVELOPE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<soapenv:Envelope'
    ' xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
    ' xmlns="urn:vim25">'
    "<soapenv:Body>{}</soapenv:Body>"
    "</soapenv:Envelope>"
)
_SOAP_NS = "{http://schemas.xmlsoap.org/soap/envelope/}"
_VIM_NS = "{urn:vim25}"
_REFLECT_NS = "{urn:reflect}"
_XSI_NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"
_XSI_TYPE = "{http://www.w3.org/2001/XMLSchema-instance}type"
_ESXCLI_NAMESPACE_RE = re.compile(r"^[a-z0-9]+(\.[a-z0-9]+)*$")
_ESXCLI_METHOD_RE = re.compile(r"^[a-z0-9]+$")
_EXECUTER_TYPE = "ReflectManagedMethodExecuter"
_CLIINFO_MOID = "ha-dynamic-type-manager-local-cli-cliinfo"


class _SSHHostKeyMismatchError(Exception):
  """Raised when an SSH server presents a different host key than pinned."""


class _PinnedHostKeyPolicy:
  """Paramiko MissingHostKeyPolicy that pins the first-seen host key."""

  def __init__(self, expected_host_key: Optional[Any] = None) -> None:
    self.expected_host_key = expected_host_key
    self.seen_key: Optional[Any] = None

  def missing_host_key(self, client: Any, hostname: str, key: Any) -> None:
    self.seen_key = key
    if self.expected_host_key is not None:
      expected_type = self.expected_host_key.get_name()
      expected_bytes = self.expected_host_key.asbytes()
      actual_type = key.get_name()
      actual_bytes = key.asbytes()
      if actual_type != expected_type or actual_bytes != expected_bytes:
        raise _SSHHostKeyMismatchError(
            f"SSH host key mismatch for '{hostname}': expected"
            f" {expected_type}, got {actual_type}."
        )
    host_keys = getattr(client, "get_host_keys", None)
    if callable(host_keys):
      host_keys().add(hostname, key.get_name(), key)


def _local_xml_name(tag: str) -> str:
  """Returns the local XML element name stripped of any Clark namespace."""
  return tag.rsplit("}", 1)[-1]


def _is_not_authenticated_soap_fault(
    fault: ElementTree.Element, fault_str: str
) -> bool:
  """Returns True if a SOAP Fault indicates an unauthenticated session."""
  lower_msg = fault_str.lower()
  if "notauthenticated" in lower_msg or "not authenticated" in lower_msg:
    return True
  detail = fault.find("detail")
  if detail is None:
    for child in fault:
      if _local_xml_name(child.tag) == "detail":
        detail = child
        break
  if detail is not None:
    for elem in detail.iter():
      if "notauthenticated" in _local_xml_name(elem.tag).lower():
        return True
      if "notauthenticated" in (elem.get(_XSI_TYPE) or "").lower():
        return True
  return False


def _xml_element_to_python(element: ElementTree.Element) -> Any:
  """Converts an XML DataObject element recursively into dicts/lists/strings."""
  children = list(element)
  if not children:
    return None if element.get(_XSI_NIL) == "true" else (element.text or "")
  result: Dict[str, Any] = {}
  for child in children:
    name = _local_xml_name(child.tag)
    value = _xml_element_to_python(child)
    if name in result:
      if not isinstance(result[name], list):
        result[name] = [result[name]]
      result[name].append(value)
    else:
      result[name] = value
  return result


def _parse_esxcli_response_xml(response_xml: str) -> List[Any]:
  """Parses an ExecuteSoap <reflect:response> XML document into rows."""
  try:
    root = ElementTree.fromstring(response_xml)
  except ElementTree.ParseError as exc:
    raise models.NonRetryableError(
        f"Invalid esxcli SOAP response XML: {exc}"
    ) from exc
  children = list(root)
  if not children:
    value = _xml_element_to_python(root)
    return [] if value in (None, "") else [value]
  root_type = (root.get(_XSI_TYPE) or "").rsplit(":", 1)[-1]
  if root_type and not root_type.startswith("ArrayOf"):
    return [_xml_element_to_python(root)]
  return [_xml_element_to_python(child) for child in children]


def _extract_esxcli_fault_messages(fault_detail: Optional[str]) -> List[str]:
  """Extracts unique <errMsg> strings from an esxcli SOAP fault detail XML."""
  if not fault_detail:
    return []
  try:
    root = ElementTree.fromstring(fault_detail)
  except ElementTree.ParseError:
    cleaned = fault_detail.strip()
    return [cleaned] if cleaned else []
  messages: List[str] = []
  for elem in root.iter():
    if _local_xml_name(elem.tag) == "errMsg" and elem.text:
      msg = elem.text.strip()
      if msg and msg not in messages:
        messages.append(msg)
  return messages


class ESXiClient:
  """Unified client for standalone ESXi host interaction via pyVmomi and SSH."""

  def __init__(
      self,
      host_ip: str,
      user: str,
      password: str,
      fallback_password: Optional[str] = None,
  ) -> None:
    """Initializes ESXi connection target and credentials.

    Args:
        host_ip: Primary internal IP address or reachable hostname of the host.
        user: Account username (typically 'root').
        password: Active ASCII root password for authentication.
        fallback_password: Optional secondary password to attempt if primary
          authentication encounters invalid credentials (e.g. rotated root password).
    """
    self.host_ip = host_ip
    self.user = user
    self.password = password
    self.fallback_password = fallback_password
    self._service_instance = None
    self._host_system = None
    self._ssh_client = None
    self._executer_moid: Optional[str] = None
    self._cli_info_cache: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    logger.debug(
        "Initialized ESXiClient targeting host %s with user '%s' (fallback"
        " password provided: %s)",
        self.host_ip,
        self.user,
        bool(fallback_password),
    )

  def _is_auth_error(self, exc: Exception) -> bool:
    """Returns True if exception represents an authentication / credentials failure."""
    exc_str = str(exc)
    exc_type = type(exc).__name__
    auth_cls = getattr(paramiko, "AuthenticationException", None)
    if isinstance(auth_cls, type) and isinstance(exc, auth_cls):
      return True
    return (
        "Cannot authenticate" in exc_str
        or "401" in exc_str
        or "403" in exc_str
        or "InvalidLogin" in exc_str
        or "InvalidLogin" in exc_type
        or "AuthenticationException" in exc_type
        or "Authentication failed" in exc_str
    )

  def _smart_connect(self, password: str) -> Any:
    """Connects to pyVmomi using the designated password."""
    if hasattr(connect, "SmartConnectNoSSL"):
      return connect.SmartConnectNoSSL(
          host=self.host_ip,
          user=self.user,
          pwd=password,
          port=constants.NetworkingDefaults.HTTPS_PORT,
      )
    ssl_ctx = (
        ssl._create_unverified_context()
        if hasattr(ssl, "_create_unverified_context")
        else None
    )
    return connect.SmartConnect(
        host=self.host_ip,
        user=self.user,
        pwd=password,
        port=constants.NetworkingDefaults.HTTPS_PORT,
        sslContext=ssl_ctx,
    )

  def connect_pyvmomi(self) -> Any:
    """Establishes an authenticated pyVmomi connection to ESXi host port 443.

    Attempts connection with primary password. If authentication fails and a
    fallback password is provided, attempts fallback authentication.

    Returns:
        pyVim.connect ServiceInstance object.

    Raises:
        models.NonRetryableError: On 401/403 credential failure or missing pkg.
        models.RetryableError: On transient socket network error or timeout.
    """
    if self._service_instance:
      return self._service_instance

    logger.debug(
        "Connecting to pyVmomi API on https://%s:%d/sdk",
        self.host_ip,
        constants.NetworkingDefaults.HTTPS_PORT,
    )
    try:
      si = self._smart_connect(self.password)
      self._service_instance = si
      return si
    except Exception as exc:  # pylint: disable=broad-exception-caught
      if (
          self._is_auth_error(exc)
          and self.fallback_password
          and self.fallback_password != self.password
      ):
        logger.warning(
            "Primary password authentication failed on ESXi host '%s'."
            " Retrying with fallback password...",
            self.host_ip,
        )
        try:
          si = self._smart_connect(self.fallback_password)
          self._service_instance = si
          self.password = self.fallback_password
          return si
        except Exception as fb_exc:  # pylint: disable=broad-exception-caught
          if self._is_auth_error(fb_exc):
            raise models.NonRetryableError(
                f"Authentication failed on ESXi host '{self.host_ip}' with"
                " both primary and fallback passwords."
            ) from fb_exc
          raise models.RetryableError(
              "Failed to connect to ESXi pyVmomi API at"
              f" '{self.host_ip}' with fallback password."
          ) from fb_exc

      if self._is_auth_error(exc):
        raise models.NonRetryableError(
            f"Authentication failed on ESXi host '{self.host_ip}'."
        ) from exc
      raise models.RetryableError(
          f"Failed to connect to ESXi pyVmomi API at '{self.host_ip}'."
      ) from exc

  def _get_soap_session_cookie(self, si: Any, host: Any) -> str:
    """Extracts the authenticated vSphere session cookie from pyVmomi stubs."""
    for obj in (host, si):
      stub = getattr(obj, "_stub", None)
      cookie = getattr(stub, "cookie", None)
      if isinstance(cookie, str) and cookie.strip():
        return cookie.strip()
    raise models.NonRetryableError(
        f"Authenticated pyVmomi session cookie unavailable for ESXi host"
        f" '{self.host_ip}'."
    )

  def _post_soap(
      self,
      path: str,
      soap_action: str,
      body_xml: str,
      timeout_seconds: int = constants.NetworkingDefaults.HTTP_TIMEOUT_SECONDS,
  ) -> ElementTree.Element:
    """Posts a SOAP envelope to ESXi over port 443 using the pyVmomi cookie."""
    if not requests:
      raise models.NonRetryableError(
          "requests package is not installed in interpreter."
      )
    si = self.connect_pyvmomi()
    host = self.get_host_system()
    cookie = self._get_soap_session_cookie(si, host)
    url = (
        f"https://{self.host_ip}:{constants.NetworkingDefaults.HTTPS_PORT}"
        f"{path}"
    )
    headers = {
        "Content-Type": "text/xml; charset=utf-8",
        "SOAPAction": soap_action,
        "Cookie": cookie,
    }
    try:
      with warnings.catch_warnings():
        if urllib3 is not None and hasattr(urllib3, "exceptions"):
          warnings.simplefilter(
              "ignore", urllib3.exceptions.InsecureRequestWarning
          )
        resp = requests.post(
            url,
            data=_SOAP_ENVELOPE.format(body_xml).encode("utf-8"),
            headers=headers,
            verify=False,
            timeout=timeout_seconds,
        )
    except Exception as exc:  # pylint: disable=broad-exception-caught
      raise models.RetryableError(
          f"ESXi SOAP request to '{path}' on '{self.host_ip}' failed: {exc}"
      ) from exc

    status_code = getattr(resp, "status_code", 200)
    if status_code in (401, 403):
      self.disconnect()
      raise models.NonRetryableError(
          f"ESXi SOAP authentication/authorization failure [HTTP {status_code}]"
          f" on '{path}' for '{self.host_ip}'."
      )
    # Exclude HTTP 500 here because ESXi /sdk and /vsan return HTTP 500 for
    # SOAP 1.1 faults; only retry HTTP 500 if the response is not valid SOAP
    # fault XML.
    if (
        status_code != 500
        and status_code in constants.GCPClientDefaults.RETRYABLE_HTTP_CODES
    ):
      raise models.RetryableError(
          f"ESXi SOAP transient HTTP {status_code} on '{path}' for"
          f" '{self.host_ip}'."
      )
    if status_code not in (200, 500):
      raise models.NonRetryableError(
          f"ESXi SOAP unexpected HTTP {status_code} on '{path}' for"
          f" '{self.host_ip}'."
      )

    try:
      envelope = ElementTree.fromstring(resp.text)
    except ElementTree.ParseError as exc:
      if status_code == 500:
        raise models.RetryableError(
            f"ESXi SOAP transient non-XML HTTP 500 from '{path}' on"
            f" '{self.host_ip}': {exc}"
        ) from exc
      raise models.NonRetryableError(
          f"Invalid SOAP XML response (HTTP {status_code}) from '{path}' on"
          f" '{self.host_ip}': {exc}"
      ) from exc

    body_elem = envelope.find(f"{_SOAP_NS}Body")
    if body_elem is None:
      if status_code == 500:
        raise models.RetryableError(
            f"ESXi SOAP transient HTTP 500 missing SOAP Body on '{path}' for"
            f" '{self.host_ip}'."
        )
      raise models.NonRetryableError(
          f"SOAP response from '{path}' on '{self.host_ip}' missing Body."
      )
    fault = body_elem.find(f"{_SOAP_NS}Fault")
    if fault is not None:
      fault_str = (fault.findtext("faultstring") or "SOAP fault").strip()
      if _is_not_authenticated_soap_fault(fault, fault_str):
        self.disconnect()
      raise models.NonRetryableError(
          f"ESXi SOAP fault on '{path}' for '{self.host_ip}': {fault_str}"
      )
    if status_code == 500:
      raise models.RetryableError(
          f"ESXi SOAP transient HTTP 500 without SOAP Fault on '{path}' for"
          f" '{self.host_ip}'."
      )
    return body_elem

  def _get_managed_method_executer_moid(
      self,
      timeout_seconds: int = constants.NetworkingDefaults.HTTP_TIMEOUT_SECONDS,
  ) -> str:
    """Retrieves and caches ReflectManagedMethodExecuter moId for this host."""
    if self._executer_moid:
      return self._executer_moid
    host = self.get_host_system()
    host_moid = getattr(host, "_moId", None)
    if not isinstance(host_moid, str) or not host_moid.strip():
      host_moid = "ha-host"
    body = self._post_soap(
        path=constants.VSANConstants.SDK_SOAP_PATH,
        soap_action="urn:vim25",
        body_xml=(
            '<RetrieveManagedMethodExecuter><_this type="HostSystem">'
            f"{saxutils.escape(host_moid)}</_this>"
            "</RetrieveManagedMethodExecuter>"
        ),
        timeout_seconds=timeout_seconds,
    )
    returnval = body.find(f".//{_VIM_NS}returnval")
    if returnval is None or not (returnval.text or "").strip():
      raise models.NonRetryableError(
          f"ESXi host '{self.host_ip}' did not return a"
          " ReflectManagedMethodExecuter moId."
      )
    self._executer_moid = returnval.text.strip()
    return self._executer_moid

  def _fetch_esxcli_namespace_info(
      self,
      namespace: str,
      timeout_seconds: int = constants.NetworkingDefaults.HTTP_TIMEOUT_SECONDS,
  ) -> Dict[str, List[Dict[str, Any]]]:
    """Fetches and caches CLI parameter metadata for an esxcli namespace."""
    if namespace in self._cli_info_cache:
      return self._cli_info_cache[namespace]

    executer_moid = self._get_managed_method_executer_moid(
        timeout_seconds=timeout_seconds
    )
    type_name_xml = saxutils.escape(
        f"<typeName>vim.EsxCLI.{saxutils.escape(namespace)}</typeName>"
    )
    body = self._post_soap(
        path=constants.VSANConstants.SDK_SOAP_PATH,
        soap_action="urn:vim25",
        body_xml=(
            f'<ExecuteSoap><_this type="{_EXECUTER_TYPE}">'
            f"{saxutils.escape(executer_moid)}</_this>"
            f"<moid>{_CLIINFO_MOID}</moid>"
            f"<version>{constants.VSANConstants.ESXCLI_SOAP_VERSION}</version>"
            "<method>vim.CLIInfo.FetchCLIInfo</method>"
            f"<argument><name>typeName</name><val>{type_name_xml}</val>"
            "</argument></ExecuteSoap>"
        ),
        timeout_seconds=timeout_seconds,
    )
    returnval = body.find(f".//{_VIM_NS}returnval")
    if returnval is None:
      raise models.NonRetryableError(
          f"FetchCLIInfo returned no metadata for esxcli namespace"
          f" '{namespace}' on '{self.host_ip}'."
      )
    fault = returnval.find(f"{_REFLECT_NS}fault")
    if fault is not None:
      messages = _extract_esxcli_fault_messages(
          fault.findtext(f"{_REFLECT_NS}faultDetail")
      )
      msg = "; ".join(messages) or fault.findtext(
          f"{_REFLECT_NS}faultMsg", default="FetchCLIInfo fault"
      )
      raise models.NonRetryableError(
          f"FetchCLIInfo failed for esxcli namespace '{namespace}' on"
          f" '{self.host_ip}': {msg}"
      )
    response_xml = returnval.findtext(f"{_REFLECT_NS}response")
    if not response_xml:
      raise models.NonRetryableError(
          f"FetchCLIInfo returned empty response for esxcli namespace"
          f" '{namespace}' on '{self.host_ip}'."
      )

    try:
      info_root = ElementTree.fromstring(response_xml)
    except ElementTree.ParseError as exc:
      raise models.NonRetryableError(
          f"Invalid FetchCLIInfo XML for namespace '{namespace}': {exc}"
      ) from exc

    methods: Dict[str, List[Dict[str, Any]]] = {}
    for child in info_root:
      if _local_xml_name(child.tag) != "method":
        continue
      method_name = ""
      params: List[Dict[str, Any]] = []
      for m_child in child:
        local = _local_xml_name(m_child.tag)
        if local == "name" and m_child.text:
          method_name = m_child.text.strip()
        elif local == "param":
          p_name = ""
          p_display = ""
          p_aliases: List[str] = []
          p_flag = False
          for p_child in m_child:
            p_local = _local_xml_name(p_child.tag)
            p_text = (p_child.text or "").strip()
            if p_local == "name":
              p_name = p_text
            elif p_local == "displayName":
              p_display = p_text
            elif p_local == "aliases" and p_text:
              p_aliases.append(p_text)
            elif p_local == "flag":
              p_flag = p_text.lower() == "true"
          if p_name:
            params.append({
                "name": p_name,
                "display_name": p_display,
                "aliases": p_aliases,
                "flag": p_flag,
            })
      if method_name:
        methods[method_name] = params

    self._cli_info_cache[namespace] = methods
    return methods

  @staticmethod
  def _resolve_esxcli_flag_args(
      flag_tokens: List[str],
      method_params: List[Dict[str, Any]],
      command_label: str,
  ) -> List[Tuple[str, List[str]]]:
    """Maps CLI flag tokens onto ordered ExecuteSoap parameter values."""
    alias_to_param: Dict[str, Dict[str, Any]] = {}
    for param in method_params:
      alias_to_param[f"--{param['name']}"] = param
      if param.get("display_name"):
        alias_to_param[f"--{param['display_name']}"] = param
      for alias in param.get("aliases", []):
        alias_to_param[alias] = param

    collected: Dict[str, List[str]] = {}
    idx = 0
    while idx < len(flag_tokens):
      token = flag_tokens[idx]
      if not token.startswith("-"):
        raise models.NonRetryableError(
            f"Unexpected positional argument '{token}' in esxcli command"
            f" '{command_label}'."
        )
      explicit_val: Optional[str] = None
      if "=" in token:
        flag_name, explicit_val = token.split("=", 1)
      else:
        flag_name = token

      param = alias_to_param.get(flag_name)
      if param is None:
        raise models.NonRetryableError(
            f"Unknown esxcli flag '{flag_name}' for command '{command_label}'."
        )
      param_name = param["name"]
      if explicit_val is not None:
        collected.setdefault(param_name, []).append(explicit_val)
        idx += 1
        continue

      # Consume value argument if present and not another flag; treat bare
      # boolean/presence flags (e.g. '-x') as 'true'.
      next_is_value = idx + 1 < len(flag_tokens) and not flag_tokens[
          idx + 1
      ].startswith("-")
      if param.get("flag"):
        if next_is_value and flag_tokens[idx + 1].lower() in ("true", "false"):
          collected.setdefault(param_name, []).append(
              flag_tokens[idx + 1].lower()
          )
          idx += 2
        else:
          collected.setdefault(param_name, []).append("true")
          idx += 1
      elif next_is_value:
        collected.setdefault(param_name, []).append(flag_tokens[idx + 1])
        idx += 2
      else:
        # Some ESXi versions mark boolean flags without <flag>true</flag>.
        collected.setdefault(param_name, []).append("true")
        idx += 1

    ordered: List[Tuple[str, List[str]]] = []
    for param in method_params:
      p_name = param["name"]
      if p_name in collected:
        ordered.append((p_name, collected[p_name]))
    return ordered

  def execute_esxcli_soap(
      self,
      args: List[str],
      timeout_seconds: int = constants.VSANConstants.ESXCLI_SOAP_TIMEOUT_SECONDS,
  ) -> List[Any]:
    """Executes an esxcli command over port 443 SOAP (no SSH required).

    Uses ESXi's ReflectManagedMethodExecuter (`ExecuteSoap`) and `FetchCLIInfo`
    with the existing pyVmomi session cookie.

    Args:
        args: Tokenized esxcli arguments (e.g. ['vsan', 'cluster', 'get']).
        timeout_seconds: HTTP/SOAP request timeout in seconds.

    Returns:
        List of parsed DataObject dicts or scalar values returned by ESXi.

    Raises:
        models.NonRetryableError: On invalid command syntax or esxcli fault.
        models.RetryableError: On transient HTTP or transport errors.
    """
    path_tokens: List[str] = []
    flag_tokens: List[str] = []
    for idx, token in enumerate(args):
      if token.startswith("-"):
        flag_tokens = list(args[idx:])
        break
      path_tokens.append(token)

    if len(path_tokens) < 2:
      raise models.NonRetryableError(
          f"Invalid esxcli command arguments '{args}': expected at least"
          " namespace and command."
      )

    namespace = ".".join(path_tokens[:-1])
    method = path_tokens[-1]
    if not _ESXCLI_NAMESPACE_RE.match(namespace) or not _ESXCLI_METHOD_RE.match(
        method
    ):
      raise models.NonRetryableError(
          f"Invalid esxcli namespace/command '{namespace} {method}'."
      )

    command_label = f"esxcli {namespace} {method}"
    logger.debug(
        "Executing esxcli over SOAP on %s: %s (flags: %d)",
        self.host_ip,
        command_label,
        len(flag_tokens),
    )

    methods = self._fetch_esxcli_namespace_info(
        namespace, timeout_seconds=timeout_seconds
    )
    if method not in methods:
      raise models.NonRetryableError(
          f"esxcli method '{method}' not found in namespace '{namespace}' on"
          f" '{self.host_ip}'."
      )

    resolved_args = self._resolve_esxcli_flag_args(
        flag_tokens, methods[method], command_label
    )
    arg_xml_parts: List[str] = []
    for param_name, values in resolved_args:
      inner_xml = "".join(
          f"<{param_name}>{saxutils.escape(str(val))}</{param_name}>"
          for val in values
      )
      arg_xml_parts.append(
          f"<argument><name>{param_name}</name>"
          f"<val>{saxutils.escape(inner_xml)}</val></argument>"
      )

    executer_moid = self._get_managed_method_executer_moid(
        timeout_seconds=timeout_seconds
    )
    handler_moid = f"ha-cli-handler-{namespace.replace('.', '-')}"
    body = self._post_soap(
        path=constants.VSANConstants.SDK_SOAP_PATH,
        soap_action="urn:vim25",
        body_xml=(
            f'<ExecuteSoap><_this type="{_EXECUTER_TYPE}">'
            f"{saxutils.escape(executer_moid)}</_this>"
            f"<moid>{saxutils.escape(handler_moid)}</moid>"
            f"<version>{constants.VSANConstants.ESXCLI_SOAP_VERSION}</version>"
            f"<method>vim.EsxCLI.{namespace}.{method}</method>"
            f"{''.join(arg_xml_parts)}</ExecuteSoap>"
        ),
        timeout_seconds=timeout_seconds,
    )
    returnval = body.find(f".//{_VIM_NS}returnval")
    if returnval is None:
      return []
    fault = returnval.find(f"{_REFLECT_NS}fault")
    if fault is not None:
      messages = _extract_esxcli_fault_messages(
          fault.findtext(f"{_REFLECT_NS}faultDetail")
      )
      message = "; ".join(messages) or fault.findtext(
          f"{_REFLECT_NS}faultMsg", default="esxcli fault"
      )
      raise models.NonRetryableError(
          f"{command_label} failed on '{self.host_ip}': {message}"
      )
    response_xml = returnval.findtext(f"{_REFLECT_NS}response")
    if not response_xml:
      return []
    return _parse_esxcli_response_xml(response_xml)

  def query_vsan_storage_pool_disks(
      self,
      timeout_seconds: int = constants.NetworkingDefaults.HTTP_TIMEOUT_SECONDS,
  ) -> Tuple[List[str], List[str]]:
    """Queries vSAN ESA storage pool disk eligibility via /vsan SOAP API.

    Calls `QueryDisksForVsan` on ESXi's `/vsan` endpoint (`urn:vsan`), which
    returns `VimVsanHostDiskResultEx` entries containing `storagePoolDiskState`
    (`eligible` / `inUse`) without requiring SSH or `/sbin/vdq`.

    Args:
        timeout_seconds: HTTP/SOAP request timeout in seconds.

    Returns:
        Tuple of (eligible_disk_names, in_use_disk_names).
    """
    host = self.get_host_system()
    vsan_sys = getattr(
        getattr(host, "configManager", None), "vsanSystem", None
    )
    vsan_sys_moid = getattr(vsan_sys, "_moId", None)
    if not isinstance(vsan_sys_moid, str) or not vsan_sys_moid.strip():
      vsan_sys_moid = "vsanSystem"

    logger.debug(
        "Querying vSAN ESA storage pool disks via /vsan SOAP API on %s"
        " (HostVsanSystem: %s)...",
        self.host_ip,
        vsan_sys_moid,
    )
    body = self._post_soap(
        path=constants.VSANConstants.VSAN_SOAP_PATH,
        soap_action="urn:vsan/",
        body_xml=(
            '<QueryDisksForVsan xmlns="urn:vsan">'
            f'<_this type="HostVsanSystem">{saxutils.escape(vsan_sys_moid)}'
            "</_this></QueryDisksForVsan>"
        ),
        timeout_seconds=timeout_seconds,
    )

    eligible_disks: List[str] = []
    in_use_disks: List[str] = []
    for elem in body.iter():
      if _local_xml_name(elem.tag) != "returnval":
        continue
      canonical_name = ""
      pool_state = ""
      for child in elem:
        child_local = _local_xml_name(child.tag)
        if child_local == "disk":
          for disk_child in child:
            if _local_xml_name(disk_child.tag) == "canonicalName":
              canonical_name = (disk_child.text or "").strip()
              break
        elif child_local == "storagePoolDiskState":
          pool_state = (child.text or "").strip().lower()
      if not canonical_name:
        continue
      if pool_state == constants.VSANConstants.STORAGE_POOL_DISK_STATE_ELIGIBLE:
        eligible_disks.append(canonical_name)
      elif pool_state == constants.VSANConstants.STORAGE_POOL_DISK_STATE_IN_USE:
        in_use_disks.append(canonical_name)

    return eligible_disks, in_use_disks

  def execute_esxcli(self, args: List[str]) -> str:
    """Executes an esxcli command array on the target ESXi host via SOAP.

    Args:
        args: List of command arguments (e.g. ['vsan', 'cluster', 'get']).

    Returns:
        Text summary of the SOAP esxcli response rows.
    """
    rows = self.execute_esxcli_soap(args)
    lines: List[str] = []
    for row in rows:
      if isinstance(row, dict):
        for key, value in row.items():
          lines.append(f"{key}: {value}")
      else:
        lines.append(str(row))
    return "\n".join(lines)

  def execute_ssh_command(
      self,
      command: str,
      timeout_seconds: int = constants.NetworkingDefaults.SSH_TIMEOUT_SECONDS,
  ) -> str:
    """Executes a command over SSH.

    Args:
        command: Shell command line string to execute on ESXi host.
        timeout_seconds: Max command duration before raising timeout error.

    Returns:
        Full stdout string decoded from the command execution.

    Raises:
        models.DeployerError: If command fails or SSH connection errors.
    """
    logger.debug(
        "Executing SSH command on %s: %s",
        self.host_ip,
        command,
    )
    if not paramiko:
      raise models.NonRetryableError(
          "paramiko package is not installed in interpreter."
      )

    passwords_to_try = [self.password]
    if self.fallback_password and self.fallback_password not in passwords_to_try:
      passwords_to_try.append(self.fallback_password)

    last_auth_error = None
    ssh = None

    for pwd in passwords_to_try:
      client = paramiko.SSHClient()
      client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
      try:
        client.connect(
            hostname=self.host_ip,
            port=constants.NetworkingDefaults.SSH_PORT,
            username=self.user,
            password=pwd,
            allow_agent=False,
            look_for_keys=False,
            timeout=timeout_seconds,
        )
        ssh = client
        self.password = pwd
        break
      except Exception as exc:  # pylint: disable=broad-exception-caught
        try:
          client.close()
        except Exception:  # pylint: disable=broad-exception-caught
          pass
        if self._is_auth_error(exc):
          last_auth_error = exc
          if (
              self.fallback_password
              and pwd != self.fallback_password
          ):
            logger.warning(
                "SSH authentication failed on '%s' with primary password."
                " Retrying with fallback password...",
                self.host_ip,
            )
          continue
        raise models.RetryableError(
            f"Failed to connect via SSH to ESXi host '{self.host_ip}': {exc}"
        ) from exc

    if not ssh:
      raise models.NonRetryableError(
          f"SSH authentication failed on ESXi host '{self.host_ip}'."
      ) from last_auth_error

    try:
      _, stdout, stderr = ssh.exec_command(command, timeout=timeout_seconds)
      out = stdout.read().decode("utf-8", errors="replace")
      err = stderr.read().decode("utf-8", errors="replace")
      exit_code = stdout.channel.recv_exit_status()
      if exit_code != 0 and "vsan cluster get" not in command:
        logger.error(
            "SSH command '%s' failed on %s (exit %d): %s",
            command,
            self.host_ip,
            exit_code,
            err,
        )
        raise models.NonRetryableError(
            f"SSH command '{command}' failed with exit code {exit_code}:"
            f" {err or out}"
        )
      return out
    except Exception as exc:  # pylint: disable=broad-exception-caught
      if isinstance(exc, (models.ValidationError, models.NonRetryableError)):
        raise exc
      raise models.RetryableError(
          f"SSH execution failure on host '{self.host_ip}': {exc}"
      ) from exc
    finally:
      try:
        ssh.close()
      except Exception:  # pylint: disable=broad-exception-caught
        pass

  def connect_ssh_with_key(
      self,
      pkey: Any,
      timeout_seconds: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_CONNECT_TIMEOUT_SECONDS
      ),
      expected_host_key: Optional[Any] = None,
  ) -> Any:
    """Establishes an SSH session authenticated with an in-memory private key.

    Intended for ESXi 9.1.2+ Day-0 root bootstrap where the host installs a
    one-time public key from instance metadata while root is locked. Both
    authentication failures (key not yet installed by host) and transient
    transport failures raise models.RetryableError so callers can poll cleanly.
    When `expected_host_key` is supplied (e.g. on reconnect within the same
    bootstrap session), a mismatched host key raises models.NonRetryableError.

    Args:
        pkey: In-memory Paramiko PKey instance (e.g. ECDSAKey or RSAKey).
        timeout_seconds: TCP/SSH handshake and auth timeout in seconds.
        expected_host_key: Optional Paramiko PKey to pin the remote SSH server's
          host key across reconnects.

    Returns:
        Connected paramiko.SSHClient instance (caller is responsible for closing).

    Raises:
        models.NonRetryableError: If paramiko is not installed or the remote
          SSH host key does not match `expected_host_key`.
        models.RetryableError: If authentication or socket connection fails.
    """
    if not paramiko:
      raise models.NonRetryableError(
          "paramiko package is not installed in interpreter."
      )

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(_PinnedHostKeyPolicy(expected_host_key))
    try:
      client.connect(
          hostname=self.host_ip,
          port=constants.NetworkingDefaults.SSH_PORT,
          username=self.user,
          pkey=pkey,
          allow_agent=False,
          look_for_keys=False,
          timeout=timeout_seconds,
          banner_timeout=timeout_seconds,
          auth_timeout=timeout_seconds,
      )
      return client
    except _SSHHostKeyMismatchError as exc:
      try:
        client.close()
      except Exception:  # pylint: disable=broad-exception-caught
        pass
      raise models.NonRetryableError(
          f"SSH host key verification failed for ESXi host '{self.host_ip}':"
          f" {exc}"
      ) from exc
    except Exception as exc:  # pylint: disable=broad-exception-caught
      try:
        client.close()
      except Exception:  # pylint: disable=broad-exception-caught
        pass
      if self._is_auth_error(exc):
        raise models.RetryableError(
            f"SSH public-key authentication not yet accepted by ESXi host"
            f" '{self.host_ip}': {exc}"
        ) from exc
      raise models.RetryableError(
          f"Failed to connect via SSH (key auth) to ESXi host"
          f" '{self.host_ip}': {exc}"
      ) from exc

  def run_command_on_ssh_session(
      self,
      ssh: Any,
      command: str,
      stdin_data: Optional[str] = None,
      timeout_seconds: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_COMMAND_TIMEOUT_SECONDS
      ),
      max_output_bytes: int = (
          constants.PasswordResetDefaults.BOOTSTRAP_SSH_MAX_OUTPUT_BYTES
      ),
  ) -> Tuple[int, str, str]:
    """Executes a command on an existing SSH session with optional stdin input.

    Never logs stdin_data so secrets (such as root passwords passed to passwd)
    never appear in console output, log files, or exception messages. Drains
    stdout and stderr concurrently with a bounded memory cap and wall-clock
    deadline to avoid SSH channel buffer deadlocks or unbounded reads.

    Args:
        ssh: Connected paramiko.SSHClient instance.
        command: Remote shell command to execute.
        stdin_data: Optional UTF-8 text to write to the remote command's stdin.
        timeout_seconds: Max command duration in seconds.
        max_output_bytes: Max bytes retained per stream (stdout/stderr).

    Returns:
        Tuple of (exit_code, stdout_text, stderr_text).

    Raises:
        models.RetryableError: On SSH transport or execution errors.
    """
    logger.debug(
        "Executing SSH session command on %s: %s",
        self.host_ip,
        command,
    )
    try:
      stdin, stdout, stderr = ssh.exec_command(
          command, timeout=timeout_seconds
      )
      if stdin_data is not None:
        stdin.write(stdin_data)
        stdin.flush()
        if getattr(stdin, "channel", None) is not None:
          stdin.channel.shutdown_write()

      channel = getattr(stdout, "channel", None)
      use_channel_poll = (
          channel is not None
          and callable(getattr(channel, "recv_ready", None))
          and callable(getattr(channel, "recv_stderr_ready", None))
          and callable(getattr(channel, "exit_status_ready", None))
          and isinstance(channel.exit_status_ready(), bool)
      )
      if use_channel_poll:
        out_chunks: List[bytes] = []
        err_chunks: List[bytes] = []
        out_len = 0
        err_len = 0
        deadline = time.monotonic() + timeout_seconds
        while True:
          did_read = False
          if channel.recv_ready():
            chunk = channel.recv(4096)
            if chunk:
              did_read = True
              if out_len < max_output_bytes:
                take = chunk[: max_output_bytes - out_len]
                out_chunks.append(take)
                out_len += len(take)
          if channel.recv_stderr_ready():
            chunk = channel.recv_stderr(4096)
            if chunk:
              did_read = True
              if err_len < max_output_bytes:
                take = chunk[: max_output_bytes - err_len]
                err_chunks.append(take)
                err_len += len(take)
          if (
              channel.exit_status_ready()
              and not channel.recv_ready()
              and not channel.recv_stderr_ready()
          ):
            break
          if time.monotonic() >= deadline:
            try:
              channel.close()
            except Exception:  # pylint: disable=broad-exception-caught
              pass
            raise TimeoutError(
                f"SSH session command timed out after {timeout_seconds}s"
            )
          if not did_read:
            time.sleep(0.05)
        exit_code = channel.recv_exit_status()
        out = b"".join(out_chunks).decode("utf-8", errors="replace")
        err = b"".join(err_chunks).decode("utf-8", errors="replace")
      else:
        raw_out = stdout.read(max_output_bytes)
        raw_err = stderr.read(max_output_bytes)
        out = raw_out.decode("utf-8", errors="replace")
        err = raw_err.decode("utf-8", errors="replace")
        exit_code = stdout.channel.recv_exit_status()
      return exit_code, out, err
    except Exception as exc:  # pylint: disable=broad-exception-caught
      raise models.RetryableError(
          f"SSH session command '{command}' failed on host"
          f" '{self.host_ip}': {exc}"
      ) from exc

  def get_host_system(self) -> Any:
    """Retrieves the root HostSystem managed object reference via pyVmomi."""
    if self._host_system:
      return self._host_system
    si = self.connect_pyvmomi()
    content = si.RetrieveContent()
    container = content.viewManager.CreateContainerView(
        content.rootFolder, [vim.HostSystem], True
    )
    try:
      hosts = container.view
      if not hosts:
        raise models.NonRetryableError(
            f"No HostSystem found in ESXi inventory for {self.host_ip}"
        )
      self._host_system = hosts[0]
      return self._host_system
    finally:
      container.Destroy()

  def get_network_system(self) -> Any:
    """Retrieves HostNetworkSystem (networkSystem) for port group control."""
    host = self.get_host_system()
    network_system = getattr(host.configManager, "networkSystem", None)
    if not network_system:
      raise models.NonRetryableError(
          f"HostNetworkSystem not accessible on ESXi host {self.host_ip}"
      )
    return network_system

  def get_account_manager(self) -> Any:
    """Retrieves HostLocalAccountManager (accountManager) for authentication."""
    host = self.get_host_system()
    account_mgr = getattr(host.configManager, "accountManager", None)
    if not account_mgr:
      raise models.NonRetryableError(
          f"HostLocalAccountManager not accessible on ESXi host {self.host_ip}"
      )
    return account_mgr

  def get_resource_pool_and_folder(self) -> Tuple[Any, Any]:
    """Resolves standalone root resource pool and VM folder.

    Returns:
        Tuple of (ResourcePool, Folder) managed object references.
    """
    host = self.get_host_system()
    resource_pool = getattr(host.parent, "resourcePool", None)

    si = self.connect_pyvmomi()
    content = si.RetrieveContent()
    folder = None

    for child in getattr(content.rootFolder, "childEntity", []) or []:
      if hasattr(child, "vmFolder"):
        folder = child.vmFolder
        break

    if not folder:
      parent = getattr(host, "parent", None)
      grandparent = getattr(parent, "parent", None) if parent else None
      if grandparent and hasattr(grandparent, "vmFolder"):
        folder = grandparent.vmFolder

    if not resource_pool or not folder:
      raise models.NonRetryableError(
          "Failed to resolve ResourcePool or VM Folder on ESXi host"
          f" '{self.host_ip}' (pool: {resource_pool}, folder: {folder})."
      )

    return resource_pool, folder

  def disconnect(self) -> None:
    """Terminates active pyVmomi connections cleanly."""
    if self._service_instance and connect and hasattr(connect, "Disconnect"):
      try:
        logger.debug(
            "Disconnecting ESXiClient pyVmomi session for host %s", self.host_ip
        )
        connect.Disconnect(self._service_instance)
      except Exception:  # pylint: disable=broad-exception-caught
        pass
      self._service_instance = None
      self._host_system = None
      self._executer_moid = None
      self._cli_info_cache.clear()
