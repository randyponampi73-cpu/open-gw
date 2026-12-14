use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

use crate::ProviderError;

/// Validates an outbound provider URL against SSRF risks (PRD Section 7.7).
/// - Remote providers MUST use `https://`, contain no userinfo credentials, and never target
///   loopback, RFC1918 private, link-local/metadata (`169.254.169.254`), or unspecified IP ranges.
/// - `allow_local_loopback` (v0.2 local providers) permits `http://` or `https://` strictly on
///   `127.0.0.1`, `::1`, or `localhost`.
pub fn validate_provider_url(raw: &str, allow_local_loopback: bool) -> Result<Url, ProviderError> {
    let parsed = Url::parse(raw.trim())
        .map_err(|err| ProviderError::UnsafeUrl(format!("invalid URL: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ProviderError::UnsafeUrl(
            "URL must not contain embedded userinfo credentials".to_owned(),
        ));
    }

    let scheme = parsed.scheme();
    if allow_local_loopback {
        if scheme != "http" && scheme != "https" {
            return Err(ProviderError::UnsafeUrl(format!(
                "unsupported scheme '{scheme}'; expected http or https"
            )));
        }
    } else if scheme != "https" {
        return Err(ProviderError::UnsafeUrl(format!(
            "remote provider URL must use https://, got '{scheme}'"
        )));
    }

    let host = parsed
        .host()
        .ok_or_else(|| ProviderError::UnsafeUrl("URL is missing host".to_owned()))?;

    match host {
        Host::Domain(domain) => {
            let lower = domain.to_ascii_lowercase();
            let is_localhost_name =
                lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local");
            if allow_local_loopback {
                if lower != "localhost" {
                    return Err(ProviderError::UnsafeUrl(format!(
                        "local loopback provider only allows localhost/127.0.0.1/::1, got '{domain}'"
                    )));
                }
            } else if is_localhost_name || lower == "metadata.google.internal" {
                return Err(ProviderError::UnsafeUrl(format!(
                    "blocked internal/local hostname '{domain}'"
                )));
            }
        }
        Host::Ipv4(ip) => {
            if allow_local_loopback {
                if !ip.is_loopback() {
                    return Err(ProviderError::UnsafeUrl(format!(
                        "local loopback provider requires 127.0.0.1, got '{ip}'"
                    )));
                }
            } else if is_blocked_ipv4(ip) {
                return Err(ProviderError::UnsafeUrl(format!(
                    "blocked non-public IPv4 address '{ip}'"
                )));
            }
        }
        Host::Ipv6(ip) => {
            if allow_local_loopback {
                if !ip.is_loopback() {
                    return Err(ProviderError::UnsafeUrl(format!(
                        "local loopback provider requires ::1, got '{ip}'"
                    )));
                }
            } else if is_blocked_ipv6(ip) {
                return Err(ProviderError::UnsafeUrl(format!(
                    "blocked non-public IPv6 address '{ip}'"
                )));
            }
        }
    }

    Ok(parsed)
}

#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_cgnat
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped_v4);
    }
    let segments = ip.segments();
    let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_unique_local || is_link_local
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_ssrf_targets_for_remote_providers() {
        assert!(validate_provider_url("https://api.example.com/v1", false).is_ok());
        assert!(validate_provider_url("http://api.example.com/v1", false).is_err());
        assert!(validate_provider_url("https://127.0.0.1/v1", false).is_err());
        assert!(validate_provider_url("https://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_provider_url("https://10.0.0.1/v1", false).is_err());
        assert!(validate_provider_url("https://192.168.1.5/v1", false).is_err());
        assert!(validate_provider_url("https://[::1]/v1", false).is_err());
        assert!(validate_provider_url("https://[::ffff:169.254.169.254]/v1", false).is_err());
        assert!(validate_provider_url("https://metadata.google.internal/v1", false).is_err());
        assert!(validate_provider_url("https://user:pass@api.example.com/v1", false).is_err());
    }

    #[test]
    fn permits_only_loopback_when_local_loopback_enabled() {
        assert!(validate_provider_url("http://127.0.0.1:11434/v1", true).is_ok());
        assert!(validate_provider_url("http://[::1]:11434/v1", true).is_ok());
        assert!(validate_provider_url("http://localhost:11434/v1", true).is_ok());
        assert!(validate_provider_url("http://192.168.1.10:11434/v1", true).is_err());
        assert!(validate_provider_url("https://api.example.com/v1", true).is_err());
    }
}
