//! Worker との JSON 1 行プロトコル（Python と互換）

use serde::{Deserialize, Serialize};

/// ACL ルール（wg-manager → wg-worker 間で受け渡す）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AclRule {
    pub action: String,      // "allow" | "deny"
    pub target_cidr: String,
    pub protocol: String,    // "any" | "tcp" | "udp" | "icmp"
    pub port_range: String,  // "" | "80" | "80-443"（tcp/udp のみ有効）
    pub priority: i64,
    pub description: String,
}

/// ACL の説明文の最大バイト数（nft の comment は 128 バイトまでのため、固定部分を除いた分）
pub const ACL_DESCRIPTION_MAX_BYTES: usize = 60;

/// ACL ルールを検証する。worker はこの値を nft のルール文字列へ埋め込むため、
/// 構文として解釈され得る文字（`"` `;` `\` 改行など）を含む値はここで必ず拒否する。
pub fn validate_acl_rule(peer_ip: &str, rule: &AclRule) -> Result<(), String> {
    if peer_ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err(format!("peer_ip が不正な IPv4 アドレスです: {peer_ip}"));
    }
    if !matches!(rule.action.as_str(), "allow" | "deny") {
        return Err("action は 'allow' または 'deny' のみ有効です".to_string());
    }
    if !is_ipv4_or_cidr(&rule.target_cidr) {
        return Err("target_cidr が不正な IPv4 アドレス / CIDR 形式です".to_string());
    }
    if !matches!(rule.protocol.as_str(), "any" | "tcp" | "udp" | "icmp") {
        return Err("protocol は 'any' / 'tcp' / 'udp' / 'icmp' のみ有効です".to_string());
    }
    if !rule.port_range.is_empty() {
        if !matches!(rule.protocol.as_str(), "tcp" | "udp") {
            return Err("port_range は tcp / udp のみ指定可能です".to_string());
        }
        if !is_valid_port_range(&rule.port_range) {
            return Err("port_range は「80」または「80-443」の形式（1〜65535）で指定してください".to_string());
        }
    }
    if rule.description.len() > ACL_DESCRIPTION_MAX_BYTES {
        return Err(format!(
            "説明は {} バイト（全角約 {} 文字）以内で入力してください",
            ACL_DESCRIPTION_MAX_BYTES,
            ACL_DESCRIPTION_MAX_BYTES / 3
        ));
    }
    if rule
        .description
        .chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\\' | ';' | '#' | '\'' | '`' | '$'))
    {
        return Err("説明に使用できない文字（\" \\ ; # ' ` $ や制御文字）が含まれています".to_string());
    }
    Ok(())
}

/// "192.168.1.10" または "192.168.1.0/24" 形式の IPv4 か
fn is_ipv4_or_cidr(s: &str) -> bool {
    match s.split_once('/') {
        None => s.parse::<std::net::Ipv4Addr>().is_ok(),
        Some((addr, prefix)) => {
            addr.parse::<std::net::Ipv4Addr>().is_ok()
                && !prefix.is_empty()
                && prefix.chars().all(|c| c.is_ascii_digit())
                && prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false)
        }
    }
}

/// "80" または "80-443"（1〜65535、開始 <= 終了）か
fn is_valid_port_range(s: &str) -> bool {
    let port = |p: &str| -> Option<u16> {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        p.parse::<u16>().ok().filter(|&n| n >= 1)
    };
    match s.split_once('-') {
        None => port(s).is_some(),
        Some((a, b)) => matches!((port(a), port(b)), (Some(a), Some(b)) if a <= b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(target: &str, proto: &str, ports: &str, desc: &str) -> AclRule {
        AclRule {
            action: "deny".into(),
            target_cidr: target.into(),
            protocol: proto.into(),
            port_range: ports.into(),
            priority: 100,
            description: desc.into(),
        }
    }

    #[test]
    fn 正常なルールは通る() {
        assert!(validate_acl_rule("10.0.0.2", &rule("192.168.0.0/24", "any", "", "LAN 禁止")).is_ok());
        assert!(validate_acl_rule("10.0.0.2", &rule("8.8.8.8", "udp", "53", "")).is_ok());
        assert!(validate_acl_rule("10.0.0.2", &rule("0.0.0.0/0", "tcp", "80-443", "web")).is_ok());
    }

    #[test]
    fn nft構文を注入できる値は拒否する() {
        let bad = [
            rule("192.168.0.0/24", "any", "", "x\"; flush ruleset; #"),
            rule("192.168.0.0/24", "any", "", "改行\nadd"),
            rule("192.168.0.0/24 accept; flush ruleset", "any", "", ""),
            rule("192.168.0.0/24", "tcp", "80 accept; flush ruleset", ""),
            rule("192.168.0.0/24", "tcp", "80-", ""),
            rule("192.168.0.0/24", "tcp", "443-80", ""),
            rule("192.168.0.0/24", "tcp", "0", ""),
            rule("192.168.0.0/33", "any", "", ""),
            rule("fd00::/8", "any", "", ""),
            rule("192.168.0.0/24", "icmp", "80", ""),
            rule("192.168.0.0/24", "gre", "", ""),
        ];
        for r in &bad {
            assert!(validate_acl_rule("10.0.0.2", r).is_err(), "通ってしまった: {:?}", r);
        }
        assert!(validate_acl_rule("10.0.0.2 ip daddr 0.0.0.0/0", &rule("1.1.1.1", "any", "", "")).is_err());
    }

    #[test]
    fn 説明の長さ制限() {
        assert!(validate_acl_rule("10.0.0.2", &rule("1.1.1.1", "any", "", &"あ".repeat(20))).is_ok());
        assert!(validate_acl_rule("10.0.0.2", &rule("1.1.1.1", "any", "", &"あ".repeat(21))).is_err());
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WorkerRequest {
    GetPublicKey,
    GetPeerStats,
    PeerSet {
        public_key: String,
        allowed_ips: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
    },
    PeerRemove {
        public_key: String,
    },
    UpdateWireGuard,
    /// ピアの ACL を nftables に適用する。rules が空なら当該ピアのルールを削除。
    ApplyAclRules {
        peer_ip: String,
        rules: Vec<AclRule>,
    },
    /// 全ピアの ACL を一括再適用（起動時リストア用）
    ReloadAllAcl {
        peers: Vec<PeerAclEntry>,
    },
}

/// ReloadAllAcl で渡すピアごとのエントリ
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerAclEntry {
    pub peer_ip: String,
    pub rules: Vec<AclRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peers: Option<Vec<PeerStat>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStat {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: Vec<String>,
    pub latest_handshake: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}
