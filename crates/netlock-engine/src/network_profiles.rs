use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlock_domain::{
    ActiveNetworkInfo, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID, NetworkAdapterKind, NetworkProfile,
};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS, HANDLE};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIfTable2,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2, MIB_IF_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_intf_opcode_current_connection,
    wlan_interface_state_connected,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

use crate::win_utils::{
    aligned_buffer_capacity_bytes, aligned_buffer_resize, aligned_byte_buffer, from_pwstr,
};

#[derive(Debug, Clone)]
pub struct AdapterCounters {
    pub adapter_guid: String,
    pub interface_index: u32,
    pub interface_name: String,
    pub friendly_name: String,
    pub description: String,
    pub ssid: Option<String>,
    pub kind: NetworkAdapterKind,
    pub is_connected: bool,
    pub is_vpn_or_warp: bool,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub in_octets: u64,
    pub out_octets: u64,
}

/// Pure profile matcher: when Wi-Fi `ssid` is present, matches `ssid` first (preferring matching `adapter_guid`);
/// matches `adapter_guid` alone only for profiles with no non-empty `ssid`; else falls back to default unknown policy.
pub fn resolve_profile_for_adapter<'a>(
    adapter: &ActiveNetworkInfo,
    profiles: &'a [NetworkProfile],
) -> Option<&'a NetworkProfile> {
    let norm_guid = adapter.adapter_guid.trim().to_ascii_lowercase();

    if let Some(ssid) = &adapter.ssid {
        let norm_ssid = ssid.trim().to_ascii_lowercase();
        if !norm_ssid.is_empty() {
            if let Some(p) = profiles.iter().find(|p| {
                p.ssid
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase() == norm_ssid)
                    .unwrap_or(false)
                    && p.adapter_guid
                        .as_deref()
                        .map(|g| g.trim().to_ascii_lowercase() == norm_guid)
                        .unwrap_or(false)
            }) {
                return Some(p);
            }
            if let Some(p) = profiles.iter().find(|p| {
                p.ssid
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase() == norm_ssid)
                    .unwrap_or(false)
            }) {
                return Some(p);
            }
        }
    }

    if let Some(p) = profiles.iter().find(|p| {
        let profile_has_ssid = p
            .ssid
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        !profile_has_ssid
            && p.adapter_guid
                .as_deref()
                .map(|g| g.trim().to_ascii_lowercase() == norm_guid)
                .unwrap_or(false)
    }) {
        return Some(p);
    }

    profiles
        .iter()
        .find(|p| p.id == DEFAULT_UNKNOWN_NETWORK_PROFILE_ID || p.is_default_unknown_policy)
}

/// Returns true if an adapter description/friendly name indicates a virtual/hypervisor/tunnel interface.
pub fn is_virtual_adapter_fields(
    kind: NetworkAdapterKind,
    is_vpn_or_warp: bool,
    interface_name: &str,
    friendly_name: &str,
) -> bool {
    if is_vpn_or_warp || matches!(kind, NetworkAdapterKind::Vpn | NetworkAdapterKind::Loopback) {
        return true;
    }
    let combined = format!(
        "{} {}",
        interface_name.to_ascii_lowercase(),
        friendly_name.to_ascii_lowercase()
    );
    combined.contains("vmware")
        || combined.contains("vmnet")
        || combined.contains("virtualbox")
        || combined.contains("vbox")
        || combined.contains("vethernet")
        || combined.contains("hyper-v")
        || combined.contains("wi-fi direct")
        || combined.contains("virtual adapter")
        || combined.contains("bluetooth")
        || combined.contains("loopback")
        || combined.contains("npcap")
        || combined.contains("teredo")
        || combined.contains("6to4")
        || combined.contains("isatap")
        || combined.contains("tailscale")
        || combined.contains("zerotier")
        || combined.contains("nordlynx")
        || combined.contains("docker")
        || combined.contains("wsl")
        || combined.contains("wan miniport")
}

/// Returns true if an adapter represents a virtual switch, hypervisor bridge, Wi-Fi Direct, Bluetooth, or VPN/tunnel interface.
pub fn is_virtual_adapter(adapter: &ActiveNetworkInfo) -> bool {
    is_virtual_adapter_fields(
        adapter.kind,
        adapter.is_vpn_or_warp,
        &adapter.interface_name,
        &adapter.friendly_name,
    )
}

fn has_routable_ipv4_list(ipv4_addresses: &[String]) -> bool {
    ipv4_addresses
        .iter()
        .any(|ip| !ip.starts_with("169.254.") && ip != "0.0.0.0")
}

#[allow(clippy::too_many_arguments)]
fn score_adapter_fields(
    is_connected: bool,
    kind: NetworkAdapterKind,
    is_vpn_or_warp: bool,
    interface_name: &str,
    friendly_name: &str,
    ipv4_addresses: &[String],
    ssid: Option<&str>,
    live_bps: u64,
    session_bytes: u64,
) -> i32 {
    let mut score = 0i32;
    if is_connected {
        score += 10_000;
    }
    if !is_virtual_adapter_fields(kind, is_vpn_or_warp, interface_name, friendly_name) {
        score += 4_000;
    }
    if has_routable_ipv4_list(ipv4_addresses) {
        score += 1_500;
    } else if !ipv4_addresses.is_empty() && ipv4_addresses.iter().all(|ip| ip.starts_with("169.254.")) {
        score -= 1_000;
    }
    if ssid.is_some_and(|s| !s.trim().is_empty()) {
        score += 500;
    }
    if live_bps > 0 {
        score += 300;
    }
    if session_bytes > 0 {
        score += 100;
    }
    match kind {
        NetworkAdapterKind::Wifi | NetworkAdapterKind::Ethernet => score += 200,
        NetworkAdapterKind::Mobile => score += 100,
        NetworkAdapterKind::Other => {}
        NetworkAdapterKind::Vpn | NetworkAdapterKind::Loopback => score -= 2_000,
    }
    score
}

/// Scores an adapter so connected physical Wi-Fi/Ethernet adapters outrank VMnet/virtual/APIPA interfaces.
pub fn adapter_priority_score(adapter: &ActiveNetworkInfo) -> i32 {
    score_adapter_fields(
        adapter.is_connected,
        adapter.kind,
        adapter.is_vpn_or_warp,
        &adapter.interface_name,
        &adapter.friendly_name,
        &adapter.ipv4_addresses,
        adapter.ssid.as_deref(),
        adapter.upload_bps + adapter.download_bps,
        adapter.upload_bytes_session + adapter.download_bytes_session,
    )
}

/// Selects the primary connected network adapter, preferring physical Wi-Fi/Ethernet over VMnet/virtual/APIPA.
pub fn pick_primary_adapter(networks: &[ActiveNetworkInfo]) -> Option<&ActiveNetworkInfo> {
    networks
        .iter()
        .filter(|n| n.is_connected)
        .max_by_key(|n| adapter_priority_score(n))
}

fn has_vpn_driver_token(text: &str) -> bool {
    text.contains("warp")
        || text.contains("cloudflare")
        || text.contains("wintun")
        || text.contains("wireguard")
        || text.contains("tap-windows")
        || text.contains("openvpn")
        || text.contains("tailscale")
        || text.contains("zerotier")
        || text.contains("nordlynx")
        || text.contains("vpn")
        || text.contains("tunnel")
        || text.contains("wan miniport")
}

/// Classifies an interface using IANA ifType and adapter description/friendly name.
pub fn classify_adapter(if_type: u32, description: &str, friendly: &str) -> (NetworkAdapterKind, bool) {
    let lower_desc = description.to_ascii_lowercase();
    let lower_name = friendly.to_ascii_lowercase();

    if if_type == 24 {
        return (NetworkAdapterKind::Loopback, false);
    }
    if if_type == 131 || has_vpn_driver_token(&lower_desc) {
        return (NetworkAdapterKind::Vpn, true);
    }
    // Check physical IANA types before loose substring matching on user-editable friendly names.
    if if_type == 71 {
        return (NetworkAdapterKind::Wifi, false);
    }
    if if_type == 6 {
        return (NetworkAdapterKind::Ethernet, false);
    }
    if if_type == 243 || if_type == 244 {
        return (NetworkAdapterKind::Mobile, false);
    }
    if has_vpn_driver_token(&lower_name) {
        return (NetworkAdapterKind::Vpn, true);
    }
    let combined = format!("{lower_desc} {lower_name}");
    if combined.contains("wi-fi") || combined.contains("wifi") || combined.contains("wireless") {
        return (NetworkAdapterKind::Wifi, false);
    }
    if combined.contains("wwan") || combined.contains("mobile") {
        return (NetworkAdapterKind::Mobile, false);
    }
    (NetworkAdapterKind::Other, false)
}

fn query_wifi_ssids() -> HashMap<String, String> {
    let mut ssids = HashMap::new();
    unsafe {
        let mut negotiated = 0u32;
        let mut client = HANDLE::default();
        if WlanOpenHandle(2, None, &mut negotiated, &mut client) != ERROR_SUCCESS.0 {
            return ssids;
        }

        let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(client, None, &mut list_ptr) == ERROR_SUCCESS.0 && !list_ptr.is_null() {
            let count = (*list_ptr).dwNumberOfItems as usize;
            let items = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
            for item in items {
                if item.isState == wlan_interface_state_connected {
                    let mut data_size = 0u32;
                    let mut data_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                    let rc = WlanQueryInterface(
                        client,
                        &item.InterfaceGuid,
                        wlan_intf_opcode_current_connection,
                        None,
                        &mut data_size,
                        &mut data_ptr,
                        None,
                    );
                    if rc == ERROR_SUCCESS.0 && !data_ptr.is_null() {
                        if (data_size as usize) >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                            let attrs = &*(data_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>());
                            let ssid_len = (attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize)
                                .min(attrs.wlanAssociationAttributes.dot11Ssid.ucSSID.len());
                            if ssid_len > 0 {
                                let ssid = String::from_utf8_lossy(
                                    &attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len],
                                )
                                .into_owned();
                                let guid = format!(
                                    "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
                                    item.InterfaceGuid.data1,
                                    item.InterfaceGuid.data2,
                                    item.InterfaceGuid.data3,
                                    item.InterfaceGuid.data4[0],
                                    item.InterfaceGuid.data4[1],
                                    item.InterfaceGuid.data4[2],
                                    item.InterfaceGuid.data4[3],
                                    item.InterfaceGuid.data4[4],
                                    item.InterfaceGuid.data4[5],
                                    item.InterfaceGuid.data4[6],
                                    item.InterfaceGuid.data4[7],
                                );
                                ssids.insert(guid.to_ascii_lowercase(), ssid);
                            }
                        }
                        WlanFreeMemory(data_ptr);
                    }
                }
            }
            WlanFreeMemory(list_ptr.cast());
        }
        let _ = WlanCloseHandle(client, None);
    }
    ssids
}

fn query_if_table_octets() -> HashMap<u32, (u64, u64)> {
    let mut out = HashMap::new();
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr).0 == ERROR_SUCCESS.0 && !table_ptr.is_null() {
            let count = (*table_ptr).NumEntries as usize;
            let rows: &[MIB_IF_ROW2] = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for row in rows {
                out.insert(row.InterfaceIndex, (row.InOctets, row.OutOctets));
            }
            FreeMibTable(table_ptr.cast());
        }
    }
    out
}

/// Enumerates live non-loopback Windows network adapters with IPv4/IPv6, Wi-Fi SSID, and MIB octets.
pub fn enumerate_adapters() -> Vec<AdapterCounters> {
    let ssids = query_wifi_ssids();
    let octets = query_if_table_octets();
    let mut results = Vec::new();

    unsafe {
        let mut buf = aligned_byte_buffer(16_384);
        let mut buf_len = aligned_buffer_capacity_bytes(&buf) as u32;
        let mut rc = ERROR_BUFFER_OVERFLOW.0;
        for _ in 0..4 {
            rc = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                None,
                Some(buf.as_mut_ptr().cast()),
                &mut buf_len,
            );
            if rc != ERROR_BUFFER_OVERFLOW.0 || buf_len == 0 {
                break;
            }
            aligned_buffer_resize(&mut buf, (buf_len as usize).saturating_add(1024));
            buf_len = aligned_buffer_capacity_bytes(&buf) as u32;
        }
        if rc != ERROR_SUCCESS.0 {
            return results;
        }

        let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        while !ptr.is_null() {
            let aa = &*ptr;
            let if_type = aa.IfType;
            let if_index = aa.Anonymous1.Anonymous.IfIndex;
            let is_connected = aa.OperStatus == IfOperStatusUp;

            let adapter_guid = if !aa.AdapterName.0.is_null() {
                std::ffi::CStr::from_ptr(aa.AdapterName.0.cast())
                    .to_string_lossy()
                    .into_owned()
            } else {
                format!("if_{if_index}")
            };

            let friendly_name = from_pwstr(aa.FriendlyName).unwrap_or_else(|| adapter_guid.clone());
            let description = from_pwstr(aa.Description).unwrap_or_default();
            let (kind, is_vpn_or_warp) = classify_adapter(if_type, &description, &friendly_name);

            if kind != NetworkAdapterKind::Loopback {
                let mut ipv4 = Vec::new();
                let mut ipv6 = Vec::new();
                let mut unicast = aa.FirstUnicastAddress;
                while !unicast.is_null() {
                    let ua = &*unicast;
                    if !ua.Address.lpSockaddr.is_null() {
                        let family = (*ua.Address.lpSockaddr).sa_family;
                        if family == AF_INET
                            && (ua.Address.iSockaddrLength as usize) >= std::mem::size_of::<SOCKADDR_IN>()
                        {
                            let sin = &*(ua.Address.lpSockaddr.cast::<SOCKADDR_IN>());
                            let ip = IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr)));
                            ipv4.push(ip.to_string());
                        } else if family == AF_INET6
                            && (ua.Address.iSockaddrLength as usize) >= std::mem::size_of::<SOCKADDR_IN6>()
                        {
                            let sin6 = &*(ua.Address.lpSockaddr.cast::<SOCKADDR_IN6>());
                            let ip = IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.u.Byte));
                            ipv6.push(ip.to_string());
                        }
                    }
                    unicast = ua.Next;
                }

                let ssid = ssids.get(&adapter_guid.to_ascii_lowercase()).cloned();
                let (in_octets, out_octets) = octets.get(&if_index).copied().unwrap_or((0, 0));

                results.push(AdapterCounters {
                    adapter_guid,
                    interface_index: if_index,
                    interface_name: description.clone(),
                    friendly_name,
                    description,
                    ssid,
                    kind,
                    is_connected,
                    is_vpn_or_warp,
                    ipv4_addresses: ipv4,
                    ipv6_addresses: ipv6,
                    in_octets,
                    out_octets,
                });
            }

            ptr = aa.Next;
        }
    }

    results.sort_by(|a, b| {
        let sa = score_adapter_fields(
            a.is_connected,
            a.kind,
            a.is_vpn_or_warp,
            &a.interface_name,
            &a.friendly_name,
            &a.ipv4_addresses,
            a.ssid.as_deref(),
            0,
            a.in_octets.saturating_add(a.out_octets),
        );
        let sb = score_adapter_fields(
            b.is_connected,
            b.kind,
            b.is_vpn_or_warp,
            &b.interface_name,
            &b.friendly_name,
            &b.ipv4_addresses,
            b.ssid.as_deref(),
            0,
            b.in_octets.saturating_add(b.out_octets),
        );
        sb.cmp(&sa).then_with(|| a.friendly_name.cmp(&b.friendly_name))
    });

    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlock_domain::{FirewallMode, QuotaAction, QuotaPeriod};

    #[test]
    fn resolves_by_guid_then_ssid_then_default() {
        let default_p = NetworkProfile::default_unknown_policy();
        let mut wifi_p = NetworkProfile {
            id: "home_wifi".into(),
            name: "Home Wi-Fi".into(),
            is_default_unknown_policy: false,
            adapter_guid: None,
            ssid: Some("CafeNet".into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: Some(FirewallMode::WhitelistGuard),
            ask_to_connect_enabled: true,
            update_block_enabled: false,
            quota_enabled: false,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 0,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: None,
        };
        let profiles = vec![default_p.clone(), wifi_p.clone()];

        let adapter = ActiveNetworkInfo {
            adapter_guid: "{AAA-BBB}".into(),
            interface_name: "Intel Wi-Fi".into(),
            friendly_name: "Wi-Fi".into(),
            ssid: Some("CafeNet".into()),
            kind: NetworkAdapterKind::Wifi,
            is_connected: true,
            is_vpn_or_warp: false,
            ipv4_addresses: vec![],
            ipv6_addresses: vec![],
            assigned_profile_id: String::new(),
            assigned_profile_name: String::new(),
            upload_bps: 0,
            download_bps: 0,
            upload_bytes_session: 0,
            download_bytes_session: 0,
        };

        let matched = resolve_profile_for_adapter(&adapter, &profiles).expect("ssid match");
        assert_eq!(matched.id, "home_wifi");

        wifi_p.ssid = Some("Other".into());
        let profiles_fallback = vec![default_p, wifi_p];
        let fallback = resolve_profile_for_adapter(&adapter, &profiles_fallback).expect("default match");
        assert_eq!(fallback.id, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID);
    }

    #[test]
    fn classifies_warp_and_wifi_adapters() {
        let (kind, is_vpn) = classify_adapter(6, "Cloudflare WARP Tunnel", "CloudflareWARP");
        assert_eq!(kind, NetworkAdapterKind::Vpn);
        assert!(is_vpn);

        let (kind_w, is_vpn_w) = classify_adapter(71, "Intel(R) Wi-Fi 6", "Wi-Fi");
        assert_eq!(kind_w, NetworkAdapterKind::Wifi);
        assert!(!is_vpn_w);

        // User-friendly name containing "VPN" must not override physical Wi-Fi/Ethernet driver type
        let (kind_named, is_vpn_named) = classify_adapter(71, "Intel(R) Wi-Fi 6 AX201", "Office VPN");
        assert_eq!(kind_named, NetworkAdapterKind::Wifi);
        assert!(!is_vpn_named);

        let (kind_ts, is_vpn_ts) = classify_adapter(6, "Tailscale Tunnel", "Tailscale");
        assert_eq!(kind_ts, NetworkAdapterKind::Vpn);
        assert!(is_vpn_ts);
    }

    #[test]
    fn physical_wifi_adapter_outranks_vmware_virtual_and_apipa_adapters() {
        let mk = |friendly: &str, iface: &str, kind: NetworkAdapterKind, ssid: Option<&str>, ip: &str, is_vpn: bool| {
            ActiveNetworkInfo {
                adapter_guid: format!("{{{friendly}}}"),
                interface_name: iface.into(),
                friendly_name: friendly.into(),
                ssid: ssid.map(str::to_string),
                kind,
                is_connected: true,
                is_vpn_or_warp: is_vpn,
                ipv4_addresses: vec![ip.into()],
                ipv6_addresses: vec![],
                assigned_profile_id: String::new(),
                assigned_profile_name: String::new(),
                upload_bps: 0,
                download_bps: 0,
                upload_bytes_session: 0,
                download_bytes_session: 0,
            }
        };

        let wifi = mk("Wi-Fi", "Intel(R) Wi-Fi 6 AX201", NetworkAdapterKind::Wifi, Some("HomeWiFi"), "192.168.1.42", false);
        let vmnet = mk("VMware Network Adapter VMnet1", "VMware Virtual Ethernet Adapter for VMnet1", NetworkAdapterKind::Ethernet, None, "192.168.59.1", false);
        let apipa = mk("Ethernet", "Realtek PCIe GbE Family Controller", NetworkAdapterKind::Ethernet, None, "169.254.10.2", false);
        let wifi_direct = mk("Local Area Connection* 10", "Microsoft Wi-Fi Direct Virtual Adapter #2", NetworkAdapterKind::Wifi, None, "169.254.22.1", false);

        assert!(!is_virtual_adapter(&wifi));
        assert!(is_virtual_adapter(&vmnet));
        assert!(is_virtual_adapter(&wifi_direct));
        assert!(adapter_priority_score(&wifi) > adapter_priority_score(&vmnet));
        assert!(adapter_priority_score(&wifi) > adapter_priority_score(&apipa));
        assert!(adapter_priority_score(&wifi) > adapter_priority_score(&wifi_direct));
    }

    #[test]
    fn ssid_takes_precedence_over_shared_wifi_adapter_guid() {
        let default_p = NetworkProfile::default_unknown_policy();
        let mk_wifi_profile = |id: &str, ssid: &str| NetworkProfile {
            id: id.into(),
            name: ssid.into(),
            is_default_unknown_policy: false,
            adapter_guid: Some("{WIFI-CARD-GUID}".into()),
            ssid: Some(ssid.into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: Some(FirewallMode::WhitelistGuard),
            ask_to_connect_enabled: true,
            update_block_enabled: false,
            quota_enabled: false,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 0,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: None,
        };
        let home = mk_wifi_profile("wifi_home", "HomeWiFi");
        let rswifi = mk_wifi_profile("wifi_rs5g", "rsWiFi-5G");
        let profiles = vec![default_p, home, rswifi];

        let adapter_rs = ActiveNetworkInfo {
            adapter_guid: "{WIFI-CARD-GUID}".into(),
            interface_name: "Intel(R) Wi-Fi 6".into(),
            friendly_name: "Wi-Fi".into(),
            ssid: Some("rsWiFi-5G".into()),
            kind: NetworkAdapterKind::Wifi,
            is_connected: true,
            is_vpn_or_warp: false,
            ipv4_addresses: vec!["192.168.1.50".into()],
            ipv6_addresses: vec![],
            assigned_profile_id: String::new(),
            assigned_profile_name: String::new(),
            upload_bps: 0,
            download_bps: 0,
            upload_bytes_session: 0,
            download_bytes_session: 0,
        };
        let matched = resolve_profile_for_adapter(&adapter_rs, &profiles).expect("rsWiFi-5G profile");
        assert_eq!(matched.id, "wifi_rs5g");

        // Unknown SSID on the same Wi-Fi card GUID must NOT be hijacked by HomeWiFi or rsWiFi-5G!
        let mut adapter_other = adapter_rs;
        adapter_other.ssid = Some("CafeGuest".into());
        let fallback = resolve_profile_for_adapter(&adapter_other, &profiles).expect("default fallback");
        assert_eq!(fallback.id, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID);
    }
}
