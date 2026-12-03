# run_security_slicing_contextual.py
# Security-aware Service Slicing and Dynamic Quarantine in SDN/Open vSwitch.
# Extended demo version: three QoS slices + premium whitelist + proof of selective mitigation.

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import OVSController
from mininet.link import TCLink
from mininet.cli import CLI

import subprocess
import time
import os

# Queue IDs / slices
QUEUE_BEST_EFFORT = 0
QUEUE_PREMIUM = 1
QUEUE_QUARANTINE = 2

class Topology(Topo):
    def __init__(self):
        super().__init__()

        h1 = self.addHost("h1")  # premium client
        h2 = self.addHost("h2")  # best-effort client
        h3 = self.addHost("h3")  # secondary client
        h4 = self.addHost("h4")  # suspicious / compromised host
        h5 = self.addHost("h5")  # protected critical server
        h6 = self.addHost("h6")  # best-effort server
        soc = self.addHost("soc")

        s1 = self.addSwitch("s1")
        s2 = self.addSwitch("s2")

        self.addLink(h1, s1, bw=10)
        self.addLink(h2, s1, bw=10)
        self.addLink(h3, s1, bw=10)
        self.addLink(h4, s1, bw=10)
        self.addLink(soc, s1, bw=10)

        # Bottleneck/shared trunk where service slicing/QoS is enforced.
        self.addLink(s1, s2, bw=10)

        self.addLink(h5, s2, bw=10)
        self.addLink(h6, s2, bw=10)

class AdmissionController:
    def __init__(self, slice_name, max_bw_bps):
        self.slice_name = slice_name
        self.max_bw = max_bw_bps
        self.allocated_bw = 0

    def request_admission(self, requested_bw_bps):
        if self.allocated_bw + requested_bw_bps <= self.max_bw:
            self.allocated_bw += requested_bw_bps
            return True
        return False


def clear_old_ovs_state(net):
    print("[DEBUG] Pulizia stato OVS precedente: flows, meters, QoS, mirrors...")
    for sw_name in ["s1", "s2"]:
        sw = net.get(sw_name)
        sw.cmd(f'ovs-ofctl -O OpenFlow13 del-flows {sw_name}')
        sw.cmd(f'ovs-ofctl -O OpenFlow13 del-meters {sw_name}')
        sw.cmd(f'ovs-vsctl clear Bridge {sw_name} mirrors')
        for intf in sw.intfNames():
            if intf != "lo":
                sw.cmd(f'ovs-vsctl clear Port {intf} qos')


def setup_service_slicing_qos(net):
    """Create three HTB queues on the s1-s2 trunk and on the reverse trunk.
    queue 0: best effort, queue 1: premium, queue 2: quarantine.
    """
    s1 = net.get('s1')
    s2 = net.get('s2')

    s1_trunk = s1.connectionsTo(s2)[0][0].name
    s2_trunk = s2.connectionsTo(s1)[0][0].name

    print("[DEBUG] Configurazione Service Slicing QoS con 3 code HTB")
    print(f"[DEBUG] s1 trunk={s1_trunk}, s2 trunk={s2_trunk}")

    # Total trunk capacity = 10 Mbps.
    # q0 best effort: min 1 Mbps, max 4 Mbps
    # q1 premium: min 5 Mbps, max 8 Mbps
    # q2 quarantine: min 128 kbps, max 512 kbps
    for sw, port in [(s1, s1_trunk), (s2, s2_trunk)]:
        cmd = (
            f'ovs-vsctl set port {port} qos=@qos -- '
            f'--id=@qos create qos type=linux-htb other-config:max-rate=10000000 '
            f'queues:{QUEUE_BEST_EFFORT}=@q0 queues:{QUEUE_PREMIUM}=@q1 queues:{QUEUE_QUARANTINE}=@q2 -- '
            f'--id=@q0 create queue other-config:min-rate=1000000 other-config:max-rate=4000000 -- '
            f'--id=@q1 create queue other-config:min-rate=5000000 other-config:max-rate=8000000 -- '
            f'--id=@q2 create queue other-config:min-rate=128000 other-config:max-rate=512000'
        )
        sw.cmd(cmd)

    return s1_trunk, s2_trunk


meter_id_counter = 1

def install_slice_flow(net, admission_controller, switch_name, src_ip, dst_ip, queue_id, requested_bw_bps, label):
    """Install OpenFlow rule for a service slice: meter + set_queue + normal forwarding."""
    global meter_id_counter

    print(
        f"[SLICE REQUEST] {label}: {src_ip}->{dst_ip}, "
        f"queue={queue_id}, requested={requested_bw_bps/1000000:.2f} Mbps"
    )

    if not admission_controller.request_admission(requested_bw_bps):
        print(
            f"[-] [ADMISSION REJECTED] {label}: insufficient resources in "
            f"{admission_controller.slice_name} slice"
        )
        return False

    sw = net.get(switch_name)
    rate_kbps = int(requested_bw_bps / 1000)
    meter_id = meter_id_counter
    meter_id_counter += 1

    meter_cmd = (
        f'ovs-ofctl -O OpenFlow13 add-meter {switch_name} '
        f'"meter={meter_id},kbps,band=type=drop,rate={rate_kbps}"'
    )
    flow_cmd = (
        f'ovs-ofctl -O OpenFlow13 add-flow {switch_name} '
        f'"priority=200,ip,nw_src={src_ip},nw_dst={dst_ip},'
        f'actions=meter:{meter_id},set_queue:{queue_id},normal"'
    )
    sw.cmd(meter_cmd)
    sw.cmd(flow_cmd)

    print(
        f"[+] [ADMISSION ACCEPTED] {label}: meter={meter_id}, rate={rate_kbps} kbps, "
        f"queue={queue_id}, allocated={admission_controller.allocated_bw/1000000:.2f} Mbps"
    )
    return True


def setup_static_service_slices(net):
    """Classify initial flows into premium, best-effort and initial suspicious/best-effort slices."""
    h1, h2, h3, h4, h5, h6 = [net.get(h) for h in ["h1", "h2", "h3", "h4", "h5", "h6"]]

    premium_ac = AdmissionController("premium", max_bw_bps=5000000)
    best_effort_ac = AdmissionController("best-effort", max_bw_bps=4000000)
    suspicious_ac = AdmissionController("suspicious-initial", max_bw_bps=2000000)

    # Premium slice: h1 is authorized to access the protected critical server h5.
    install_slice_flow(net, premium_ac, 's1', h1.IP(), h5.IP(), QUEUE_PREMIUM, 3000000, "PREMIUM h1->h5")

    # Best-effort slice: ordinary traffic toward the non-critical server h6.
    install_slice_flow(net, best_effort_ac, 's1', h2.IP(), h6.IP(), QUEUE_BEST_EFFORT, 1500000, "BEST-EFFORT h2->h6")
    install_slice_flow(net, best_effort_ac, 's1', h3.IP(), h6.IP(), QUEUE_BEST_EFFORT, 1000000, "BEST-EFFORT h3->h6")

    # Monitored non-premium access to the critical server.
    # h3 is NOT whitelisted: it can reach h5 if traffic is normal, but the SOC still scores it.
    install_slice_flow(net, best_effort_ac, 's1', h3.IP(), h5.IP(), QUEUE_BEST_EFFORT, 500000, "MONITORED h3->h5")

    # Suspicious host has two possible destinations:
    # - h4->h5 is the dangerous flow and may be quarantined/dropped;
    # - h4->h6 is unrelated best-effort traffic and must keep working after the h4->h5 drop.
    install_slice_flow(net, best_effort_ac, 's1', h4.IP(), h6.IP(), QUEUE_BEST_EFFORT, 500000, "BEST-EFFORT h4->h6")

    # Suspicious host initially receives normal/best-effort treatment toward h5.
    # The SOC may overwrite it with queue 2 or drop using higher-priority OpenFlow rules.
    install_slice_flow(net, suspicious_ac, 's1', h4.IP(), h5.IP(), QUEUE_BEST_EFFORT, 1000000, "INITIAL-SUSPICIOUS h4->h5")


def setup_port_mirroring(net):
    s1 = net.get('s1')
    soc = net.get('soc')
    print("[DEBUG] Configurazione Port Mirroring verso SOC")

    s1_soc_intf = s1.connectionsTo(soc)[0][0].name
    mirror_cmd = (
        f'ovs-vsctl -- set Bridge s1 mirrors=@m -- '
        f'--id=@soc_port get Port {s1_soc_intf} -- '
        f'--id=@m create Mirror name=soc_mirror select-all=true output-port=@soc_port'
    )
    s1.cmd(mirror_cmd)
    print(f"[DEBUG] Mirror interface verso SOC: {s1_soc_intf}")
    return s1_soc_intf


def generate_suspicious_udp_burst(host, dst_ip, packets=6, label="MALWARE_DOS"):
    """Generate reliable suspicious UDP packets with Scapy inside Mininet.
    Netcat may send only one packet or be missed during mirroring; this makes the test reproducible.
    """
    cmd = (
        "python3 -c \""
        "from scapy.all import IP, UDP, Raw, send; "
        f"send(IP(dst='{dst_ip}')/UDP(dport=9999)/Raw(load=b'{label}'), count={packets}, inter=0.03, verbose=False)"
        "\""
    )
    host.cmd(cmd)


def generate_security_slicing_tests(net):
    h1, h2, h3, h4, h5, h6 = [net.get(h) for h in ["h1", "h2", "h3", "h4", "h5", "h6"]]

    print("[DEBUG] Avvio server UDP/iperf e listener applicativi")
    h5.cmd('iperf -s -u -i 1 > log_premium_server_h5.txt &')
    h6.cmd('iperf -s -u -i 1 > log_best_effort_server_h6.txt &')
    h5.cmd('nc -lk -u -p 9999 > /dev/null &')
    h6.cmd('nc -lk -u -p 9999 > /dev/null &')
    time.sleep(1)

    print("[DEBUG] Warm-up ARP")
    h1.cmd(f'ping -c 1 {h5.IP()} > /dev/null')
    h2.cmd(f'ping -c 1 {h6.IP()} > /dev/null')
    h3.cmd(f'ping -c 1 {h5.IP()} > /dev/null')
    h4.cmd(f'ping -c 1 {h5.IP()} > /dev/null')
    h4.cmd(f'ping -c 1 {h6.IP()} > /dev/null')

    print("[EXPERIMENT 1] Basic connectivity")
    h1.cmd(f'ping -c 3 {h5.IP()} > log_connectivity_h1_h5.txt')
    h2.cmd(f'ping -c 3 {h6.IP()} > log_connectivity_h2_h6.txt')
    h3.cmd(f'ping -c 3 {h5.IP()} > log_connectivity_h3_h5_monitored_before_attack.txt')
    h4.cmd(f'ping -c 3 {h5.IP()} > log_connectivity_h4_h5_before_attack.txt')
    h4.cmd(f'ping -c 3 {h6.IP()} > log_connectivity_h4_h6_before_attack.txt')

    print("[EXPERIMENT 2] Service slicing: premium vs best-effort")
    # Premium generates significant traffic, but it is whitelisted by the SOC because it is admitted to queue 1.
    h1.cmd(f'iperf -c {h5.IP()} -u -b 3M -t 6 > log_premium_client_h1.txt &')
    # Best-effort traffic is kept lower to avoid dominating the demo; it is still classified into queue 0.
    h2.cmd(f'iperf -c {h6.IP()} -u -b 1M -t 6 > log_best_effort_client_h2.txt &')
    time.sleep(8)

    print("[EXPERIMENT 3] Suspicious flow: first stage moves h4->h5 into quarantine slice")
    generate_suspicious_udp_burst(h4, h5.IP(), packets=1, label="FIRST_STAGE_MALWARE_DOS")
    time.sleep(2)

    print("[EXPERIMENT 4] Repeated suspicious traffic: second stage selectively drops h4->h5")
    generate_suspicious_udp_burst(h4, h5.IP(), packets=3, label="SECOND_STAGE_MALWARE_BOTNET_DOS")
    time.sleep(4)

    print("[VERIFY] h4->h5 should fail; h1->h5, h2->h6, h3->h5 and h4->h6 should still work")
    h4.cmd(f'ping -W 1 -c 3 {h5.IP()} > log_verify_h4_h5_after_quarantine.txt')
    h1.cmd(f'ping -W 1 -c 3 {h5.IP()} > log_verify_h1_h5_after_quarantine.txt')
    h2.cmd(f'ping -W 1 -c 3 {h6.IP()} > log_verify_h2_h6_after_quarantine.txt')
    h3.cmd(f'ping -W 1 -c 3 {h5.IP()} > log_verify_h3_h5_monitored_after_quarantine.txt')
    h4.cmd(f'ping -W 1 -c 3 {h6.IP()} > log_verify_h4_h6_after_quarantine.txt')

    print("[EXPERIMENT 5] Suspicious traffic toward normal server h6: higher threshold before quarantine")
    # Same suspicious signature, but toward the non-critical server h6.
    # It should not trigger the aggressive h5 thresholds; it reaches queue 2 only after a higher score.
    # 10 packets are used because each observed UDP/9999 event toward h6 contributes +10, so the score reaches 100 and crosses the h6 quarantine threshold of 80.
    generate_suspicious_udp_burst(h4, h6.IP(), packets=10, label="NORMAL_SERVER_MALWARE_DOS")
    time.sleep(3)
    h4.cmd(f'ping -W 1 -c 3 {h6.IP()} > log_verify_h4_h6_after_normalserver_quarantine.txt')

    h5.cmd('pkill -f "iperf -s"')
    h6.cmd('pkill -f "iperf -s"')
    h5.cmd('pkill -f "nc -lk"')
    h6.cmd('pkill -f "nc -lk"')


def collect_results(net, s1_trunk):
    s1 = net.get('s1')

    print("[DEBUG] Raccolta flow table, meter stats, queue stats, TC stats")
    with open('log_flows_s1.txt', 'w') as f:
        f.write(s1.cmd('ovs-ofctl -O OpenFlow13 dump-flows s1'))

    with open('log_meters_s1.txt', 'w') as f:
        f.write(s1.cmd('ovs-ofctl -O OpenFlow13 dump-meters s1'))

    with open('log_queue_ovs_s1.txt', 'w') as f:
        f.write(s1.cmd('ovs-ofctl -O OpenFlow13 queue-stats s1'))

    with open('log_tc_htb_s1.txt', 'w') as f:
        f.write(s1.cmd(f'tc -s class show dev {s1_trunk}'))

    with open('README_RESULTS.txt', 'w') as f:
        f.write('Key files to inspect:\n')
        f.write('- soc_log.txt: premium whitelist, v2 risk score, quarantine-slice action, selective drop action\n')
        f.write('- log_flows_s1.txt: OpenFlow rules for set_queue:0, set_queue:1, set_queue:2 and actions=drop\n')
        f.write('- log_queue_ovs_s1.txt and log_tc_htb_s1.txt: queue/slice statistics\n')
        f.write('- log_verify_h4_h5_after_quarantine.txt: suspicious flow blocked\n')
        f.write('- log_verify_h1_h5_after_quarantine.txt and log_verify_h2_h6_after_quarantine.txt: legitimate flows preserved\n')
        f.write('- log_verify_h3_h5_monitored_after_quarantine.txt: monitored non-premium access to h5 still works when benign\n')
        f.write('- log_verify_h4_h6_after_quarantine.txt: h4 is not banned from the whole network; only h4->h5 is blocked\n')
        f.write('- log_verify_h4_h6_after_normalserver_quarantine.txt: after high score toward h6, only UDP/9999 is quarantined; normal h4->h6 ping still works\n')


def run():
    topo = Topology()
    net = Mininet(topo=topo, controller=OVSController, link=TCLink)

    print("[DEBUG] Avvio rete Mininet")
    net.start()

    soc_process = None
    log_file = None

    try:
        print("[DEBUG] Warmup L2 globale")
        net.pingAll()

        clear_old_ovs_state(net)
        s1_trunk, _ = setup_service_slicing_qos(net)
        setup_static_service_slices(net)
        mirror_intf = setup_port_mirroring(net)

        h1 = net.get('h1')
        h5 = net.get('h5')
        h6 = net.get('h6')

        print("[DEBUG] Avvio SOC security-aware con whitelist premium")
        log_file = open("soc_log.txt", "w")
        soc_process = subprocess.Popen(
            ['python3', '-u', 'policy_soc_contextual_q80.py', mirror_intf, h5.IP(), h1.IP(), h6.IP()],
            stdout=log_file,
            stderr=subprocess.STDOUT
        )
        time.sleep(2)

        generate_security_slicing_tests(net)
        collect_results(net, s1_trunk)

        print("[INFO] Esperimenti completati. Usa la CLI per ispezionare manualmente la rete, poi digita exit.")
        CLI(net)

    finally:
        if soc_process is not None:
            soc_process.terminate()
        if log_file is not None:
            log_file.close()
        net.stop()
        os.system('sudo mn -c > /dev/null 2>&1')


if __name__ == "__main__":
    run()
