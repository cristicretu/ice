import Foundation

/// Well-known TCP and UDP port-to-service-name catalog.
public enum PortServiceCatalog {
    public static func service(port: UInt16, ipProtocol: UInt8) -> String? {
        switch (port, ipProtocol) {
        case (20, _): "FTP data"
        case (21, _): "FTP"
        case (22, _): "SSH"
        case (23, _): "Telnet"
        case (25, _): "SMTP"
        case (53, _): "DNS"
        case (67, _), (68, _): "DHCP"
        case (80, _): "HTTP"
        case (110, _): "POP3"
        case (123, _): "NTP"
        case (137...139, _): "NetBIOS"
        case (143, _): "IMAP"
        case (161, _), (162, _): "SNMP"
        case (389, _): "LDAP"
        case (443, 17): "QUIC (HTTP/3)"
        case (443, _): "HTTPS"
        case (445, _): "SMB"
        case (465, _): "SMTPS"
        case (500, _), (4500, _): "IPsec IKE"
        case (587, _): "SMTP submission"
        case (636, _): "LDAPS"
        case (853, _): "DNS over TLS"
        case (993, _): "IMAPS"
        case (995, _): "POP3S"
        case (1194, _): "OpenVPN"
        case (1883, _): "MQTT"
        case (1900, _): "SSDP"
        case (3306, _): "MySQL"
        case (3389, _): "RDP"
        case (3478...3481, _): "STUN/TURN"
        case (5060, _), (5061, _): "SIP"
        case (5222, _): "XMPP"
        case (5223, _): "Apple Push"
        case (5228, _): "Google FCM"
        case (5351, _): "NAT-PMP"
        case (5353, _): "mDNS"
        case (5432, _): "PostgreSQL"
        case (5900, _): "VNC"
        case (6379, _): "Redis"
        case (8080, _): "HTTP alt"
        case (8443, _): "HTTPS alt"
        case (27017, _): "MongoDB"
        case (41641, 17): "Tailscale"
        case (51820, _): "WireGuard"
        default: nil
        }
    }

    public static func formattedPort(_ port: UInt16, ipProtocol: UInt8) -> String {
        if let name = service(port: port, ipProtocol: ipProtocol) {
            return "\(port) (\(name))"
        }
        return String(port)
    }
}
