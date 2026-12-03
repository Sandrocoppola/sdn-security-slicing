# policy_soc_contextual.py
# Security-aware Service Slicing SOC for SDN/Open vSwitch experiments.
# Base logic: same risk scoring strategy as v2.
# Added feature: premium flows toward the protected server are whitelisted and never penalized.
# Remediation: low thresholds for critical server, higher thresholds for normal servers.

from scapy.all import sniff, IP, Raw, UDP, TCP
import os
import sys
import time
from collections import defaultdict, deque

SWITCH_NAME = "s1"

# Context-aware risk thresholds.
# Critical server h5: aggressive response.
PROTECTED_QUARANTINE_THRESHOLD = 50
PROTECTED_DROP_THRESHOLD = 90

# Normal server h6: same score is computed, but remediation requires higher thresholds.
NORMAL_QUARANTINE_THRESHOLD = 80
NORMAL_DROP_THRESHOLD = 260

# Sliding-window packet-rate detection: same as v2
WINDOW_SECONDS = 2
PACKET_RATE_THRESHOLD = 20

# Queue IDs / slices
QUEUE_BEST_EFFORT = 0
QUEUE_PREMIUM = 1
QUEUE_QUARANTINE = 2

# Dynamic state
risk_score = defaultdict(int)
flow_packet_times = defaultdict(deque)
quarantine_slice_flows = set()
dropped_pairs = set()
next_meter_id = 1000

SUSPICIOUS_SIGNATURES = [
    b"MALWARE",
    b"ATTACCO",
    b"EXPLOIT",
    b"BOTNET",
    b"DOS",
]

# Filled from command-line arguments
PROTECTED_SERVER_IP = None
PREMIUM_CLIENTS = set()
NORMAL_SERVER_IPS = set()


def run_cmd(cmd):
    print(f"[CMD] {cmd}")
    os.system(cmd)
    sys.stdout.flush()


def get_l4_info(packet):
    if UDP in packet:
        return "UDP", packet[UDP].sport, packet[UDP].dport
    if TCP in packet:
        return "TCP", packet[TCP].sport, packet[TCP].dport
    return "IP", None, None


def build_service_match(proto, src_ip, dst_ip, dport=None):
    """Match the exact service flow. Used for first remediation: quarantine slice."""
    if proto == "UDP" and dport is not None:
        return f"udp,nw_src={src_ip},nw_dst={dst_ip},tp_dst={dport}"
    if proto == "TCP" and dport is not None:
        return f"tcp,nw_src={src_ip},nw_dst={dst_ip},tp_dst={dport}"
    return f"ip,nw_src={src_ip},nw_dst={dst_ip}"


def build_pair_match(src_ip, dst_ip):
    """Match all IP traffic between the suspicious source and the protected server.
    Used for final quarantine/drop, still selective because it does not block the whole host or switch port.
    """
    return f"ip,nw_src={src_ip},nw_dst={dst_ip}"


def flow_key(packet):
    proto, sport, dport = get_l4_info(packet)
    return packet[IP].src, packet[IP].dst, proto, dport


def is_whitelisted_premium(src_ip, dst_ip):
    """Premium clients are the only hosts allowed to reach the protected server without risk scoring."""
    return PROTECTED_SERVER_IP is not None and dst_ip == PROTECTED_SERVER_IP and src_ip in PREMIUM_CLIENTS


def is_normal_server(dst_ip):
    """Normal servers are monitored too, but require higher thresholds before remediation."""
    return dst_ip in NORMAL_SERVER_IPS


def update_packet_rate_score(key):
    now = time.time()
    q = flow_packet_times[key]
    q.append(now)
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()

    if len(q) > PACKET_RATE_THRESHOLD:
        return 30, f"high packet rate: {len(q)} packets/{WINDOW_SECONDS}s"
    return 0, None


def move_to_quarantine_slice(src_ip, dst_ip, proto, dport):
    """First-level remediation: do not drop immediately.
    Move suspicious service flow to the quarantine slice queue 2 and police it.
    """
    global next_meter_id

    key = (src_ip, dst_ip, proto, dport)
    if key in quarantine_slice_flows or (src_ip, dst_ip) in dropped_pairs:
        return

    meter_id = next_meter_id
    next_meter_id += 1

    # Quarantine slice: intentionally narrow bandwidth.
    meter_cmd = (
        f'ovs-ofctl -O OpenFlow13 add-meter {SWITCH_NAME} '
        f'"meter={meter_id},kbps,band=type=drop,rate=512"'
    )

    match = build_service_match(proto, src_ip, dst_ip, dport)
    flow_cmd = (
        f'ovs-ofctl -O OpenFlow13 add-flow {SWITCH_NAME} '
        f'"priority=800,{match},idle_timeout=45,'
        f'actions=meter:{meter_id},set_queue:{QUEUE_QUARANTINE},normal"'
    )

    print(
        f"[REMEDIATION-1] flow {src_ip}->{dst_ip} ({proto}/{dport}) "
        f"moved to QUARANTINE SLICE queue={QUEUE_QUARANTINE}, meter={meter_id}, rate=512 kbps"
    )
    run_cmd(meter_cmd)
    run_cmd(flow_cmd)
    quarantine_slice_flows.add(key)


def apply_selective_drop(src_ip, dst_ip, proto, dport):
    """Second-level remediation: isolate only the suspicious source -> protected server pair.
    This blocks h4 -> h5, but does not block h4 toward the whole network and does not affect h1/h2.
    """
    pair = (src_ip, dst_ip)
    if pair in dropped_pairs:
        return

    match = build_pair_match(src_ip, dst_ip)
    drop_cmd = (
        f'ovs-ofctl -O OpenFlow13 add-flow {SWITCH_NAME} '
        f'"priority=65535,{match},idle_timeout=60,actions=drop"'
    )

    print(
        f"[REMEDIATION-2] SELECTIVE QUARANTINE DROP: blocking only "
        f"traffic {src_ip}->{dst_ip} for 60s after critical score on {proto}/{dport}"
    )
    run_cmd(drop_cmd)
    dropped_pairs.add(pair)


def packet_callback(packet):
    if IP not in packet:
        return

    src_ip, dst_ip, proto, dport = flow_key(packet)
    key = (src_ip, dst_ip, proto, dport)

    # Main correction over v2: premium traffic to the critical server is explicitly whitelisted.
    # It is still mirrored by the SOC, but it does not receive risk points.
    if is_whitelisted_premium(src_ip, dst_ip):
        return

    # From this point on, the scoring is intentionally the same style as v2:
    # protected-server sensitivity + UDP service inspection + signature + packet-rate anomaly.
    is_protected_service = PROTECTED_SERVER_IP is not None and dst_ip == PROTECTED_SERVER_IP

    increment = 0
    reasons = []

    if is_protected_service:
        increment += 5
        reasons.append("protected server")

    if proto == "UDP" and dport == 9999:
        increment += 10
        reasons.append("inspected UDP service 9999")

    if Raw in packet:
        payload = packet[Raw].load
        for sig in SUSPICIOUS_SIGNATURES:
            if sig in payload:
                increment += 50
                reasons.append(f"signature {sig.decode(errors='ignore')}")
                break

    burst_increment, burst_reason = update_packet_rate_score(key)
    if burst_increment:
        increment += burst_increment
        reasons.append(burst_reason)

    if increment == 0:
        return

    risk_score[key] += increment
    print(
        f"[RISK] flow={src_ip}->{dst_ip} proto={proto} dport={dport} "
        f"+{increment} score={risk_score[key]} reasons={', '.join(reasons)}"
    )
    sys.stdout.flush()

    # Context-aware remediation:
    # - h5 is critical, so thresholds are lower and response is faster.
    # - h6 is normal, so the same score is computed but remediation requires a much higher score.
    if is_protected_service:
        if risk_score[key] >= PROTECTED_DROP_THRESHOLD:
            apply_selective_drop(src_ip, dst_ip, proto, dport)
        elif risk_score[key] >= PROTECTED_QUARANTINE_THRESHOLD:
            move_to_quarantine_slice(src_ip, dst_ip, proto, dport)
    elif is_normal_server(dst_ip):
        if risk_score[key] >= NORMAL_DROP_THRESHOLD:
            apply_selective_drop(src_ip, dst_ip, proto, dport)
        elif risk_score[key] >= NORMAL_QUARANTINE_THRESHOLD:
            move_to_quarantine_slice(src_ip, dst_ip, proto, dport)


if __name__ == "__main__":
    iface_name = sys.argv[1] if len(sys.argv) > 1 else "s1-eth5"
    PROTECTED_SERVER_IP = sys.argv[2] if len(sys.argv) > 2 else None

    # Third argument may contain one or more premium client IPs separated by commas.
    if len(sys.argv) > 3 and sys.argv[3].strip():
        PREMIUM_CLIENTS = set(ip.strip() for ip in sys.argv[3].split(",") if ip.strip())

    # Fourth argument may contain one or more normal server IPs separated by commas.
    if len(sys.argv) > 4 and sys.argv[4].strip():
        NORMAL_SERVER_IPS = set(ip.strip() for ip in sys.argv[4].split(",") if ip.strip())

    print("=== Security-aware Service Slicing SOC started ===")
    print(f"Mirror interface: {iface_name}")
    print(f"Protected server: {PROTECTED_SERVER_IP if PROTECTED_SERVER_IP else 'not specified'}")
    print(f"Premium whitelist toward protected server: {', '.join(sorted(PREMIUM_CLIENTS)) if PREMIUM_CLIENTS else 'empty'}")
    print(f"Normal monitored servers: {', '.join(sorted(NORMAL_SERVER_IPS)) if NORMAL_SERVER_IPS else 'empty'}")
    print("Slices: queue 0=best effort, queue 1=premium, queue 2=quarantine")
    print(
        "Policy: premium -> no risk; other flows -> v2 scoring; "
        f"h5 thresholds={PROTECTED_QUARANTINE_THRESHOLD}/{PROTECTED_DROP_THRESHOLD}; "
        f"normal-server thresholds={NORMAL_QUARANTINE_THRESHOLD}/{NORMAL_DROP_THRESHOLD}"
    )
    sys.stdout.flush()

    sniff(iface=iface_name, prn=packet_callback, store=0)
