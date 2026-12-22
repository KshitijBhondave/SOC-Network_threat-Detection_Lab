from pktlib import parse_dns, parse_ip, parse_tcp, parse_udp, qtype_name


def parse_packet(ts, eth_payload):
    ip = parse_ip(eth_payload)
    if not ip:
        return None
    if ip["proto"] == 6:
        tcp = parse_tcp(ip["payload"])
        if not tcp:
            return None
        f = tcp["flags"]
        if f & 0x02 and not (f & 0x10):
            kind = "syn"
        elif f & 0x12 == 0x12:
            kind = "synack"
        elif f & 0x04:
            kind = "rst"
        elif f & 0x10:
            kind = "ack"
        elif f & 0x01:
            kind = "fin"
        else:
            kind = "tcp_other"
        return {
            "ts": ts, "kind": kind, "proto": "tcp",
            "src": ip["src"], "dst": ip["dst"],
            "sport": tcp["sport"], "dport": tcp["dport"],
            "flags": tcp["flags_str"],
        }
    if ip["proto"] == 17:
        udp = parse_udp(ip["payload"])
        if not udp:
            return None
        base = {
            "ts": ts, "proto": "udp",
            "src": ip["src"], "dst": ip["dst"],
            "sport": udp["sport"], "dport": udp["dport"],
        }
        if udp["sport"] == 53 or udp["dport"] == 53:
            dns = parse_dns(udp["payload"])
            if not dns:
                base["kind"] = "dns_malformed"
                return base
            base["qname"] = dns["qname"]
            base["qtype"] = dns["qtype"]
            base["qtype_name"] = qtype_name(dns["qtype"])
            base["rcode"] = dns["rcode"]
            base["kind"] = "dns_response" if dns["qr"] else "dns_query"
            return base
        base["kind"] = "udp_other"
        return base
    return {"ts": ts, "kind": "ip_other", "proto": ip["proto"], "src": ip["src"], "dst": ip["dst"]}
