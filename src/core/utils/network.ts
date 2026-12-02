import type { ActiveNetworkInfo } from '@/types/ipc';

const VIRTUAL_ADAPTER_PATTERNS = [
  'vmware',
  'vmnet',
  'virtualbox',
  'vbox',
  'vethernet',
  'hyper-v',
  'wi-fi direct',
  'microsoft wi-fi direct',
  'bluetooth',
  'teredo',
  'isatap',
  '6to4',
  'tap-windows',
  'npcap',
  'loopback',
];

/**
 * Returns true for virtual, hypervisor, Bluetooth, or Windows Wi-Fi Direct adapters
 * that should rank below physical Wi-Fi / Ethernet NICs.
 */
export function isVirtualOrTunnelAdapter(net: ActiveNetworkInfo): boolean {
  if (net.kind === 'loopback') return true;
  const hay = `${net.interface_name} ${net.friendly_name}`.toLowerCase();
  if (VIRTUAL_ADAPTER_PATTERNS.some((pat) => hay.includes(pat))) {
    return true;
  }
  return net.is_vpn_or_warp || net.kind === 'vpn';
}

/** Returns true if the adapter holds at least one routable non-APIPA, non-loopback IPv4 address. */
export function hasRoutableIpv4(net: ActiveNetworkInfo): boolean {
  return net.ipv4_addresses.some((raw) => {
    const ip = raw.trim();
    return ip.length > 0 && !ip.startsWith('169.254.') && !ip.startsWith('127.');
  });
}

/** Returns true when all configured IPv4 addresses are APIPA link-local (`169.254.*`). */
export function isApipaOnlyAdapter(net: ActiveNetworkInfo): boolean {
  return (
    net.ipv4_addresses.length > 0 &&
    net.ipv4_addresses.every((raw) => raw.trim().startsWith('169.254.'))
  );
}

/**
 * Scores network adapters so connected physical Wi-Fi / Ethernet adapters with routable IPv4
 * and active SSID/traffic consistently rank above VMware VMnet, vEthernet, Bluetooth, and APIPA NICs.
 */
export function adapterPriorityScore(net: ActiveNetworkInfo): number {
  let score = 0;
  if (net.is_connected) score += 1000;
  if (!isVirtualOrTunnelAdapter(net)) score += 500;
  if (hasRoutableIpv4(net)) score += 300;
  if (!isApipaOnlyAdapter(net)) score += 100;

  if (net.kind === 'wifi' || net.kind === 'ethernet') score += 120;
  else if (net.kind === 'mobile') score += 90;
  else if (net.kind === 'vpn') score += 40;

  if (net.ssid && net.ssid.trim().length > 0) score += 60;
  if (net.upload_bps + net.download_bps > 0) score += 40;
  if (net.upload_bytes_session + net.download_bytes_session > 0) score += 20;
  return score;
}

/** Returns a new array of adapters ordered from highest to lowest priority. */
export function sortNetworksByPriority(networks: ActiveNetworkInfo[]): ActiveNetworkInfo[] {
  return [...networks].sort((a, b) => {
    const scoreDiff = adapterPriorityScore(b) - adapterPriorityScore(a);
    if (scoreDiff !== 0) return scoreDiff;
    const rateDiff = b.upload_bps + b.download_bps - (a.upload_bps + a.download_bps);
    if (rateDiff !== 0) return rateDiff;
    const bytesDiff =
      b.upload_bytes_session +
      b.download_bytes_session -
      (a.upload_bytes_session + a.download_bytes_session);
    if (bytesDiff !== 0) return bytesDiff;
    return a.friendly_name.localeCompare(b.friendly_name);
  });
}

/** Picks the best active physical adapter (e.g. Wi-Fi with SSID) over VMnet/APIPA interfaces. */
export function pickPrimaryNetwork(networks: ActiveNetworkInfo[]): ActiveNetworkInfo | undefined {
  return sortNetworksByPriority(networks)[0];
}

/** Splits sorted adapters into active non-APIPA physical/VPN links vs virtual/disconnected/APIPA adapters. */
export function partitionNetworks(networks: ActiveNetworkInfo[]): {
  primary: ActiveNetworkInfo[];
  secondary: ActiveNetworkInfo[];
} {
  const sorted = sortNetworksByPriority(networks);
  const primary: ActiveNetworkInfo[] = [];
  const secondary: ActiveNetworkInfo[] = [];

  for (const net of sorted) {
    const isSecondary =
      !net.is_connected ||
      isApipaOnlyAdapter(net) ||
      (isVirtualOrTunnelAdapter(net) && !net.is_vpn_or_warp);
    if (isSecondary) {
      secondary.push(net);
    } else {
      primary.push(net);
    }
  }

  return { primary, secondary };
}

/** Formats a clean display title combining friendly adapter name and Wi-Fi SSID when distinct. */
export function formatNetworkDisplayName(net: ActiveNetworkInfo): string {
  const friendly = net.friendly_name.trim();
  const ssid = net.ssid?.trim();
  if (ssid && friendly && ssid.toLowerCase() !== friendly.toLowerCase()) {
    return `${friendly} (${ssid})`;
  }
  return ssid || friendly || net.interface_name;
}
