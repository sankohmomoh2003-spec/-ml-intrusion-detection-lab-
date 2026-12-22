"""
Two fixes to cicflowmeter 0.5.0 for use as a LIVE sensor (it ships built for offline/batch pcap use):

1. main() calls create_sniffer(...) positionally, but the 5th/6th positional slots are
   (input_directory, fields) while main() passes (args.fields, args.verbose) there - so
   args.verbose (a bool) ends up in the 'fields' parameter and 'False'.split(",") raises
   AttributeError. Patch it to pass those two by keyword.

2. flow_session.garbage_collect() only flushes a flow once it has been idle for
   EXPIRED_UPDATE seconds (240s = 4 minutes), unless the flow's own duration is >= 90s.
   That is fine for batch pcap analysis but means a short live probe (a port scan hit, an
   HTTP request) would not appear in flows.csv - and so not reach the detector - for up to
   4 minutes after the traffic stopped. Lower it to a few seconds for the live lab.

3. FlowBytes.get_min_forward_header_bytes() guards against a flow with NO packets at all, but
   not against one that has packets only in the REVERSE direction (observed under heavy/
   asymmetric multi-source traffic, e.g. a DDoS from several attackers at once): the forward-only
   generator passed to min() is then empty and min() raises ValueError, which kills the whole
   sniffing thread silently (scapy just logs a WARNING and closes the socket) - after which no
   more flows are captured for the rest of the run, with no further errors to point at why.

4. Belt-and-suspenders for #3: FlowSession.process() (the per-packet callback scapy's
   AsyncSniffer calls directly as prn=) is wrapped in try/except so any OTHER latent bug of this
   kind degrades to one dropped packet instead of silently killing capture for the whole run.
"""
import importlib.util

sniffer_spec = importlib.util.find_spec("cicflowmeter.sniffer")
path = sniffer_spec.origin
src = open(path, encoding="utf-8").read()
old = "        args.fields,\n        args.verbose,\n    )\n    sniffer.start()"
new = "        fields=args.fields,\n        verbose=args.verbose,\n    )\n    sniffer.start()"
if old in src:
    open(path, "w", encoding="utf-8").write(src.replace(old, new))
    print("patched", path)
elif new in src:
    print("already patched", path)
else:
    raise SystemExit(f"pattern not found in {path}; cicflowmeter version may have changed")

const_spec = importlib.util.find_spec("cicflowmeter.constants")
path = const_spec.origin
src = open(path, encoding="utf-8").read()
old, new = "EXPIRED_UPDATE = 240", "EXPIRED_UPDATE = 10"
if old in src:
    open(path, "w", encoding="utf-8").write(src.replace(old, new))
    print("patched", path)
elif new in src:
    print("already patched", path)
else:
    raise SystemExit(f"pattern not found in {path}; cicflowmeter version may have changed")

session_spec = importlib.util.find_spec("cicflowmeter.flow_session")
path = session_spec.origin
src = open(path, encoding="utf-8").read()
old = '    def process(self, pkt: Packet):\n'
new = (
    '    def process(self, pkt: Packet):\n'
    '        try:\n'
    '            return self._process_inner(pkt)\n'
    '        except Exception:\n'
    '            # One malformed/edge-case flow must not kill the whole capture thread.\n'
    '            self.logger.exception("process() error on a packet; dropping it and continuing")\n'
    '            return None\n\n'
    '    def _process_inner(self, pkt: Packet):\n'
)
if old in src:
    open(path, "w", encoding="utf-8").write(src.replace(old, new, 1))
    print("patched", path)
elif "_process_inner" in src:
    print("already patched", path)
else:
    raise SystemExit(f"pattern not found in {path}; cicflowmeter version may have changed")

bytes_spec = importlib.util.find_spec("cicflowmeter.features.flow_bytes")
path = bytes_spec.origin
src = open(path, encoding="utf-8").read()
old = '''        if not self.flow.packets:
            return 0

        return min(
            self._header_size(packet)
            for packet, direction in self.flow.packets
            if direction == PacketDirection.FORWARD
        )'''
new = '''        sizes = [
            self._header_size(packet)
            for packet, direction in self.flow.packets
            if direction == PacketDirection.FORWARD
        ]
        return min(sizes) if sizes else 0'''
if old in src:
    open(path, "w", encoding="utf-8").write(src.replace(old, new))
    print("patched", path)
elif new in src:
    print("already patched", path)
else:
    raise SystemExit(f"pattern not found in {path}; cicflowmeter version may have changed")
