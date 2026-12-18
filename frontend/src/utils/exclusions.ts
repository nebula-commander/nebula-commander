/** Same limit as the backend's MAX_EXCLUSIONS (services/config_generator.py). */
export const MAX_EXCLUSIONS = 16;

const CIDR_RE = /^[0-9a-fA-F:.]+\/\d{1,3}$/;

/** Shape check for a local exclusion: a CIDR or an interface name/pattern. */
export function checkLocalExclusion(entry: string): string | null {
  if (/[\s,]/.test(entry)) return "Enter one interface or CIDR per entry";
  if (CIDR_RE.test(entry)) return /\/0$/.test(entry) ? "That would exclude every address" : null;
  if (!/^[A-Za-z0-9_.*+?|()[\]-]{1,64}$/.test(entry)) {
    return "Interface names may only use letters, digits and _ . - * + ? | ( ) [ ]";
  }
  return null;
}

/** Shape check for a remote exclusion: a CIDR. */
export function checkRemoteExclusion(entry: string): string | null {
  if (!CIDR_RE.test(entry)) return "Enter a CIDR, e.g. 172.16.0.0/12";
  return /\/0$/.test(entry) ? "That would exclude every address" : null;
}
