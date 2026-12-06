from threading import Lock, Thread, Event
from time import monotonic
from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP, ICMP, get_if_list
from .database import Session
from .models import Flow

class CaptureEngine:
    def __init__(self):
        self.lock = Lock()
        self.lifecycle = Lock()
        self.sniffer = None
        self.interface = None
        self.flows = {}
        self.error = None
        self.shutdown = Event()
        self.worker = None
        self.dropped_packets = 0

    def periodic_flush(self):
        shutdown = self.shutdown
        while not shutdown.wait(5):
            with self.lifecycle:
                if shutdown.is_set():
                    return
                try:
                    self.flush()
                    self.error = None
                except Exception:
                    self.error = 'Periodic storage failed; retrying'

    def packet(self, packet):
        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is None:
            return
        transport = packet.getlayer(TCP) or packet.getlayer(UDP)
        protocol = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else "OTHER"
        key = (str(ip.src), str(ip.dst), protocol, int(transport.sport) if transport else 0, int(transport.dport) if transport else 0)
        now = monotonic()
        with self.lock:
            if key not in self.flows and len(self.flows) >= 10000:
                self.dropped_packets += 1
                return
            value = self.flows.setdefault(key, [0, 0, now, now])
            value[0] += 1
            value[1] += len(bytes(ip))
            value[3] = now

    def flush(self):
        with self.lock:
            batch = self.flows
            self.flows = {}
        try:
            with Session.begin() as db:
                for key, value in batch.items():
                    db.add(Flow(source_ip=key[0], destination_ip=key[1], protocol=key[2], source_port=key[3], destination_port=key[4], packets=value[0], bytes_total=value[1], duration_seconds=max(0, value[3]-value[2])))
        except Exception:
            with self.lock:
                for key, value in batch.items():
                    current = self.flows.get(key)
                    if current:
                        current[0] += value[0]
                        current[1] += value[1]
                        current[2] = min(current[2], value[2])
                        current[3] = max(current[3], value[3])
                    else:
                        self.flows[key] = value
            raise
        return len(batch)

    def start(self, interface):
        with self.lifecycle:
            if self.sniffer is not None:
                raise ValueError("Stop the previous capture first")
            if interface not in get_if_list():
                raise ValueError("Unknown interface")
            self.error = None
            self.interface = interface
            self.sniffer = AsyncSniffer(iface=interface, store=False, prn=self.packet)
            try:
                self.sniffer.start()
                self.shutdown = Event()
                self.worker = Thread(target=self.periodic_flush, daemon=True)
                self.worker.start()
            except Exception:
                self.sniffer = None
                self.interface = None
                raise

    def stop(self):
        with self.lifecycle:
            self.shutdown.set()
            if self.sniffer is not None:
                try:
                    if self.sniffer.running:
                        self.sniffer.stop()
                    else:
                        self.sniffer.join()
                finally:
                    self.sniffer = None
                    self.interface = None
            return self.flush()

    def status(self):
        with self.lifecycle:
            with self.lock:
                return {"running": bool(self.sniffer and self.sniffer.running), "interface": self.interface, "buffered_flows": len(self.flows), "error": self.error, "dropped_packets": self.dropped_packets}

capture = CaptureEngine()
