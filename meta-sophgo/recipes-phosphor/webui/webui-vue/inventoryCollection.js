// SPDX-License-Identifier: Apache-2.0
// Treat missing data as missing, not as fabricated inventory or healthy zeros.
export async function loadInventoryCollection(api, uri) {
  const members = [];
  const pages = new Set();
  let next = uri;
  while (next) {
    if (
      typeof next !== "string" ||
      (next !== uri && !next.startsWith(uri + "?")) ||
      pages.has(next) ||
      pages.size >= 32
    )
      throw new Error("Invalid inventory pagination.");
    pages.add(next);
    const { data } = await api.get(next);
    if (!Array.isArray(data.Members))
      throw new Error("Invalid inventory collection.");
    members.push(...data.Members);
    if (members.length > 1024)
      throw new Error("Inventory collection is too large.");
    next = data["Members@odata.nextLink"] || data["@odata.nextLink"];
  }
  const seen = new Set();
  const responses = await Promise.all(
    members.map(async (member) => {
      const path = member?.["@odata.id"];
      if (
        typeof path !== "string" ||
        !path.startsWith(uri + "/") ||
        seen.has(path)
      )
        return null;
      const id = path.slice(uri.length + 1);
      try {
        const decoded = decodeURIComponent(id);
        if (
          !decoded ||
          decoded === "." ||
          decoded === ".." ||
          /[/?#\\]/.test(decoded)
        )
          return null;
      } catch (_) {
        return null;
      }
      seen.add(path);
      try {
        const response = await api.get(path);
        if (
          !response.data ||
          typeof response.data !== "object" ||
          Array.isArray(response.data) ||
          typeof response.data.Id !== "string"
        )
          return null;
        return { data: { ...response.data, "@odata.id": path } };
      } catch (_) {
        return null;
      }
    })
  );
  return {
    items: responses.filter(Boolean),
    failedCount: responses.filter((item) => !item).length,
  };
}
