export const resolveAccessControlProtection = (aclDescription: string, fallback: string): string => {
  const match = /SecAccessControlRef:\s*([^;>]+)/.exec(aclDescription || "");

  if (match) {
    const protection = match[1].trim();

    if (protection.length > 0) {
      return protection;
    }
  }

  return fallback || "";
};
