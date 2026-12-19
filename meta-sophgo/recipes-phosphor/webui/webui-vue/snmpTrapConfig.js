// SPDX-License-Identifier: Apache-2.0
export const networkProtocol = "/redfish/v1/Managers/bmc/NetworkProtocol";
const secretPattern = /^[A-Za-z0-9!@#$%&*_=+:,./?-]{12,64}$/;

export function emptyDestination() {
  return {
    Address: "",
    Port: 162,
    Version: "v3",
    Enabled: true,
    UserName: "",
    AuthenticationPassword: "",
    PrivacyPassword: "",
    Community: "",
  };
}

export function normalizeAddress(address) {
  if (typeof address !== "string" || !address || address.includes("%"))
    throw new Error("Enter an IPv4 or unscoped IPv6 receiver address.");
  if (address.includes(":")) {
    let host;
    try {
      host = new URL("http://[" + address + "]/").hostname.slice(1, -1);
    } catch (_) {
      throw new Error("Invalid IPv6 receiver address.");
    }
    if (
      host === "::" ||
      /^ff/i.test(host) ||
      /^fe[89ab]/i.test(host) ||
      /^::ffff:/i.test(host)
    )
      throw new Error("Use a unicast, non-link-local receiver address.");
    return host;
  }
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(address))
    throw new Error("Enter an IPv4 or IPv6 address, not a hostname or URL.");
  const bytes = address.split(".").map(Number);
  if (
    bytes.some((value) => value > 255) ||
    bytes[0] === 0 ||
    bytes[0] >= 224 ||
    bytes.every((value) => value === 255)
  )
    throw new Error("Use a valid unicast receiver address.");
  return bytes.join(".");
}

function metadata(entry) {
  const result = {
    Address: entry.Address,
    Port: entry.Port,
    Version: entry.Version,
    Enabled: entry.Enabled,
  };
  if (entry.Id) result.Id = entry.Id;
  if (entry.Version === "v3") result.UserName = entry.UserName;
  return result;
}

export function destinationRequest(draft, previous) {
  const result = metadata(draft);
  result.Address = normalizeAddress(draft.Address);
  result.Port = Number(draft.Port);
  if (!Number.isInteger(result.Port) || result.Port < 1 || result.Port > 65535)
    throw new Error("Trap port must be an integer from 1 to 65535.");
  if (typeof result.Enabled !== "boolean")
    throw new Error("Invalid enabled state.");
  if (result.Version === "v3") {
    if (!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(draft.UserName))
      throw new Error(
        "SNMPv3 username must start with a letter and contain 1–32 letters, digits, _ or -."
      );
    const reusable =
      previous?.Version === "v3" && previous.UserName === draft.UserName;
    for (const key of ["AuthenticationPassword", "PrivacyPassword"]) {
      const value = draft[key];
      const configured =
        key === "AuthenticationPassword"
          ? previous?.AuthenticationConfigured
          : previous?.PrivacyConfigured;
      if (value) {
        if (!secretPattern.test(value))
          throw new Error(
            "Credentials require 12–64 letters, digits or !@#$%&*_=+:,./?-; quotes, spaces and backslashes are not supported."
          );
        result[key] = value;
      } else if (!reusable || !configured) {
        throw new Error(
          "Both SNMPv3 passwords are required for a new user or protocol."
        );
      }
    }
    if (
      draft.AuthenticationPassword &&
      draft.AuthenticationPassword === draft.PrivacyPassword
    )
      throw new Error("Use different authentication and privacy passwords.");
  } else if (result.Version === "v2c") {
    if (draft.Community) {
      if (!secretPattern.test(draft.Community))
        throw new Error(
          "Community requires 12–64 safe characters; no public/private defaults are supplied."
        );
      result.Community = draft.Community;
    } else if (previous?.Version !== "v2c" || !previous.CommunityConfigured) {
      throw new Error("A community is required for a new v2c destination.");
    }
  } else {
    throw new Error("Only SNMPv3 authPriv or explicit SNMPv2c is supported.");
  }
  return result;
}

export function updatePayload(state, draft, editingId, allowInsecure) {
  const entries = state.Destinations.map(metadata);
  const index =
    editingId == null ? -1 : entries.findIndex((item) => item.Id === editingId);
  if (editingId != null && index < 0)
    throw new Error("Destination changed; reload first.");
  const previous = index < 0 ? undefined : state.Destinations[index];
  const item = destinationRequest(
    { ...draft, ...(editingId ? { Id: editingId } : {}) },
    previous
  );
  if (index < 0) entries.push(item);
  else entries[index] = item;
  return replacementPayload(state.Revision, entries, allowInsecure);
}

export function replacementPayload(revision, entries, allowInsecure) {
  if (entries.length > 8)
    throw new Error("At most eight Trap destinations are supported.");
  const seen = new Set();
  for (const item of entries) {
    const endpoint = normalizeAddress(item.Address) + "/" + item.Port;
    if (seen.has(endpoint))
      throw new Error("This receiver address and port already exist.");
    seen.add(endpoint);
    if (item.Version === "v2c" && item.Enabled && !allowInsecure)
      throw new Error("Confirm the plaintext SNMPv2c risk before saving.");
  }
  return {
    Revision: revision,
    Destinations: entries,
    AllowInsecure: !!allowInsecure,
  };
}

export function removePayload(state, id, allowInsecure) {
  if (!state.Destinations.some((item) => item.Id === id))
    throw new Error("Destination changed; reload first.");
  return replacementPayload(
    state.Revision,
    state.Destinations.filter((item) => item.Id !== id).map(metadata),
    allowInsecure
  );
}

export async function discoverTrapConfiguration(api) {
  const { data } = await api.get(networkProtocol);
  const uri = data.Oem?.DongShan?.SNMPTraps?.["@odata.id"];
  if (typeof uri !== "string" || !uri.startsWith(networkProtocol + "/Oem/"))
    throw new Error(
      "This firmware does not publish the SNMP Trap configuration resource."
    );
  const response = await api.get(uri);
  return { uri, state: response.data };
}

export async function applyTrapConfiguration(api, uri, payload) {
  const { data: result } = await api.put(uri, payload);
  if (result.Applied !== true)
    throw new Error(
      "The SNMP service did not confirm applying the configuration."
    );
  const { data: verified } = await api.get(uri);
  if (
    result.Revision !== verified.Revision ||
    JSON.stringify(result.Destinations) !==
      JSON.stringify(verified.Destinations)
  )
    throw new Error(
      "Configuration was saved but readback differs; reload before making more changes."
    );
  return verified;
}
