"""Synthetic facts-world builder used by tests and release examples."""
import json
import os
import struct

class _Core:
    ARMED = {"armed", "armed_timeout", "rearmed"}
    MARKER = 0x574454
    WAIT_NOTIFICATION = 2
    WINDOW = 0x300

    @staticmethod
    def words(data):
        return {offset: struct.unpack_from("<Q", data, offset)[0]
                for offset in range(0, len(data) - 7, 8)}


core = _Core()

KWB = {"size": 0x30, "source": "test", "WaitListEntry": 0x0, "WaitType": 0x10, "BlockState": 0x11,
       "WaitKey": 0x12, "NotificationQueue": 0x18, "Object": 0x20}
HEADER = {"size": 0x18, "source": "test", "SignalState": 0x4, "WaitListHead": 0x8}
MASK = (1 << 48) - 1
ASSUMED = {"pkt_key": 0x18, "pkt_apc": 0x20, "pkt_block": 0x50, "pkt_decoy": 0x80, "pkt_size": 0x100,
           "pkt_step": 0x200, "tp_callback": 0x38, "tp_context": 0x40, "tp_handle": 0x168, "tp_waitpkt": 0x170,
           "tp_direct": 0x188, "tp_step": 0x1000}
OBSERVED = {"pkt_key": 0x30, "pkt_apc": 0x38, "pkt_block": 0x0, "pkt_decoy": 0x50, "pkt_size": 0x70,
            "pkt_step": 0xB0, "tp_callback": 0x50, "tp_context": 0x58, "tp_handle": 0x168, "tp_waitpkt": 0x170,
            "tp_direct": 0x188, "tp_step": 0x1E0}
TP_SIZE = 0x1E0
K32 = (0x7ff800000000, 0x7ff8000fffff)


def ctx(index, salt=0xA0A0A0):
    return (core.MARKER << 40) | (salt << 8) | index


def short(address):
    """A kernel address in the facts format: without the sign-extension bits."""
    return hex(address & MASK)


class World:
    def __init__(self, layout=ASSUMED, build=("guid-1", 1, "20348.1.amd64fre")):
        self.L, self.build = layout, build
        self.kernel = 0xFFFFA00000100000     # as a pointer in memory holds it
        self.records, self.truth = [], []
        self.wait_lists = {}            # event object -> [block dict]
        self.walked = {}                # object -> type, for objects whose wait list is dumped
        self.heaps = {}                 # pid -> (base, bytearray): one run of committed user memory
        self.handle_next = {}
        self.ports = {}
        self.kmem = {}                  # packet -> bytearray(pkt_size)
        self.owners = {}                # packet -> pid
        self.inventory = {"complete": True, "handles": 0, "untyped": 0, "pages_unreadable": 0}

    def kobj(self, step=0x200):
        self.kernel += step
        return self.kernel

    def handle(self, pid, kind, obj, name=None):
        value = self.handle_next[pid]
        self.handle_next[pid] += 4
        record = {"kind": "handle", "pid": pid, "h": hex(value), "type": kind, "obj": short(obj), "access": "0x1f0003"}
        if name:
            record["name"] = name
        self.records.append(record)
        if kind in ("Event", "IoCompletion"):
            self.walked[obj] = kind
            self.wait_lists.setdefault(obj, [])
        return value

    def process(self, pid, name, specimen=True):
        self.handle_next[pid] = 0x40 + (pid % 7) * 4
        self.heaps[pid] = (0x1F000000000 + pid * 0x100000, bytearray(0x1000))
        self.records.append({"kind": "proc", "pid": pid, "name": name, "eprocess": hex(self.kobj())})
        port = self.kobj()
        self.handle(pid, "IoCompletion", port)
        self.ports[pid] = port
        self.records.append({"kind": "vad", "pid": pid, "start": hex(K32[0]), "end": hex(K32[1]),
                             "file": "\\Windows\\System32\\kernel32.dll", "private": False})
        self.records.append({"kind": "vad", "pid": pid, "start": hex(0x1E000000000), "end": hex(0x1FFFFFFFFFF),
                             "file": None, "private": True})
        if specimen:
            self.truth.append({"kind": "meta", "run": "T", "role": "parent", "pid": pid})

    def event(self, pid, index, name=None, dup_of=-1, obj=None, truth=True):
        obj = obj or self.kobj()
        value = self.handle(pid, "Event", obj, name)
        if truth:
            self.truth.append({"kind": "event", "pid": pid, "index": index, "handle": hex(value), "name": name,
                               "dup_of": dup_of, "signaled": False})
        return obj, value

    def wait(self, pid, index, event, state, callback, kind="thunk", context=None, truth=True,
             arm=None, listed=True, target_walked=True):
        """event is (object, handle, truth index) or None. Returns the thread-pool wait address."""
        L = self.L
        context = ctx(index) if context is None else context
        base, heap = self.heaps[pid]
        wait = base + len(heap)
        heap.extend(bytes(L["tp_step"]))
        packet = self.kobj(L["pkt_step"])
        packet_handle = self.handle(pid, "WaitCompletionPacket", packet)
        body, tp = bytearray(L["pkt_size"]), bytearray(TP_SIZE)
        struct.pack_into("<Q", tp, L["tp_callback"], callback)
        struct.pack_into("<Q", tp, L["tp_context"], context)
        struct.pack_into("<Q", tp, L["tp_waitpkt"], packet_handle)   # made with the wait, armed or not
        struct.pack_into("<Q", tp, 0x28, wait + 0x28)                # a self-pointer, as real structures have
        struct.pack_into("<Q", tp, L["tp_direct"], K32[0] + 0x6190)  # a code pointer inside the wait
        armed = state in core.ARMED
        if event and state != "never_armed":
            obj, handle = event[0], event[1]
            struct.pack_into("<Q", body, L["pkt_key"], wait + L["tp_direct"])
            struct.pack_into("<Q", body, L["pkt_apc"], wait)
            struct.pack_into("<Q", body, L["pkt_decoy"], obj)        # a second copy of the pointer, not the block
            at = L["pkt_block"]
            body[at + KWB["WaitType"]] = core.WAIT_NOTIFICATION
            body[at + KWB["BlockState"]] = 4 if armed else 5
            struct.pack_into("<Q", body, at + KWB["NotificationQueue"], self.ports[pid])
            struct.pack_into("<Q", body, at + KWB["Object"], obj)
            if armed:
                struct.pack_into("<Q", tp, L["tp_handle"], handle if arm is None else arm)
                if listed:
                    head = obj + HEADER["WaitListHead"]
                    struct.pack_into("<QQ", body, at + KWB["WaitListEntry"], head, head)
                    self.wait_lists[obj].append({
                        "block": short(packet + at), "wait_type": core.WAIT_NOTIFICATION, "block_state": 4,
                        "wait_key": 0, "queue": short(self.ports[pid]), "object": short(obj)})
                if not target_walked:
                    self.walked.pop(obj, None)
        heap[wait - base:wait - base + TP_SIZE] = tp
        self.kmem[packet], self.owners[packet] = body, pid
        if truth:
            self.truth.append({"kind": "wait", "pid": pid, "index": index, "tp_wait": hex(wait),
                               "event": event[2] if event else -1,
                               "arm_handle": hex(event[1]) if event else "0x0", "callback": hex(callback),
                               "callback_kind": kind, "context": hex(context), "state": state, "fired": 0})
        return wait

    def _packet_read(self, packet):
        """What a 0x100-byte read at the packet gives: its body, then whatever was allocated next."""
        out = bytearray(0x100)
        for other, body in self.kmem.items():
            if packet <= other < packet + 0x100:
                if other != packet and other - packet >= 0x40:
                    out[other - packet - 0x3C:other - packet - 0x38] = b"Wait"     # the next pool header's tag
                chunk = body[:0x100 - (other - packet)]
                out[other - packet:other - packet + len(chunk)] = chunk
        return bytes(out)

    def _user_records(self, pid, pointers):
        """The facts' memory around each user pointer seen in a packet, with holes."""
        base, heap = self.heaps[pid]
        for pointer in sorted(pointers):
            start, end = pointer - core.WINDOW, pointer + core.WINDOW
            lo, hi = max(start, base), min(end, base + len(heap))
            if lo >= hi:
                continue
            data = bytearray(end - start)
            data[lo - start:hi - start] = heap[lo - base:hi - base]
            holes = ([[0, lo - start]] if lo > start else []) + ([[hi - start, end - hi]] if hi < end else [])
            yield {"kind": "umem", "pid": pid, "addr": hex(start), "hex": bytes(data).hex(), "holes": holes}

    def drop_handle(self, obj):
        """What blind run B met: the handle list lacks this object, so its wait list is not walked either."""
        self.records = [r for r in self.records if not (r["kind"] == "handle" and r["obj"] == short(obj))]
        self.walked.pop(obj, None)

    def write(self, folder, name, serial=False, fmt=3):
        meta = {"kind": "meta", "format": fmt, "address_mask": hex(MASK), "user_window": core.WINDOW,
                "build": {"pdb_guid": self.build[0], "pdb_age": self.build[1], "nt_build_lab": self.build[2]},
                "offsets": {"kwait_block": KWB, "dispatcher_header": HEADER, "mini_packet": None}}
        objects = [{"kind": "object", "obj": short(obj), "type": kind, "signal_state": 0,
                    "wait_list": self.wait_lists[obj], "wait_list_error": None}
                   for obj, kind in self.walked.items()]
        packets, pointers = [], {}
        for packet in sorted(self.kmem):
            raw = self._packet_read(packet)
            packets.append({"kind": "packet", "obj": short(packet), "body": raw.hex()})
            for value in core.words(raw).values():
                if 0x10000 <= value <= 0x7FFFFFFEFFFF and value % 8 == 0:
                    pointers.setdefault(self.owners[packet], set()).add(value)
        user = [record for pid in sorted(pointers) for record in self._user_records(pid, pointers[pid])]
        facts, truth = os.path.join(folder, name + "-facts.jsonl"), os.path.join(folder, name + "-truth.log")
        with open(facts, "w") as stream:
            inventory = [] if self.inventory is None else [dict(self.inventory, kind="inventory")]
            for record in [meta] + self.records + inventory + objects + packets + user:
                stream.write(json.dumps(record) + "\n")
        with open(truth, "w") as stream:
            for record in self.truth:
                stream.write(("WDT-TRUTH " if serial else "") + json.dumps(record) + "\r\n")
            stream.write("WDT-READY T\r\n")
        return facts, truth


def ev(world, pid, index, **kw):
    obj, handle = world.event(pid, index, **kw)
    return (obj, handle, index)


def world_a(layout=ASSUMED):
    """The same shape as the specimen's run A: ten waits, seven of them armed."""
    w = World(layout)
    w.process(100, "powershell.exe")
    a, b, c, module = 0x1E000001000, 0x1E000002000, 0x1E000003000, K32[0] + 0x1234
    e0, e1, e2, e3 = ev(w, 100, 0), ev(w, 100, 1), ev(w, 100, 2), ev(w, 100, 3)
    e3dup = (e3[0], w.event(100, 6, dup_of=3, obj=e3[0])[1], 6)
    e4, e5, e7 = ev(w, 100, 4), ev(w, 100, 5), ev(w, 100, 7)
    w.wait(100, 0, e0, "armed", a)
    w.wait(100, 1, e0, "armed", b)
    w.wait(100, 2, e1, "armed", a)
    w.wait(100, 3, e2, "armed", module, kind="module")
    w.wait(100, 4, None, "never_armed", c)
    w.wait(100, 5, e1, "disarmed", b)
    w.wait(100, 6, e3dup, "armed", c)
    w.wait(100, 7, e4, "spent", a)
    w.wait(100, 8, e5, "armed_timeout", b)
    w.wait(100, 9, e7, "rearmed", c)
    # What the runtime itself keeps armed in the same process, and a service that is not the specimen.
    w.wait(100, 50, ev(w, 100, 50, truth=False), "armed", 0x1E000009000, context=0x1E0000ABCD0, truth=False)
    w.process(600, "svchost.exe", specimen=False)
    w.wait(600, 0, ev(w, 600, 0, truth=False), "armed", K32[0] + 0x40, context=0x1234560, truth=False)
    return w


def world_b(layout=ASSUMED):
    """Two processes sharing one named event; the layout is the same, the addresses and counts are not."""
    w = World(layout)
    w.process(212, "powershell.exe")
    w.process(340, "powershell.exe")
    a, b = 0x1E000101000, 0x1E000102000
    shared = ev(w, 212, 0, name="wdt-shared-1")
    shared_child = (shared[0], w.event(340, 0, name="wdt-shared-1", obj=shared[0])[1], 0)
    p1, p2, c1 = ev(w, 212, 1), ev(w, 212, 2), ev(w, 340, 1)
    for i in range(5):                                   # churn: made, armed, disarmed, freed slots
        w.wait(212, 60 + i, p2, "disarmed", a, context=ctx(0x3F, 0x123456), truth=False)
    w.wait(212, 0, shared, "armed", a, context=ctx(0, 0x123456))
    w.wait(212, 1, p1, "armed", b, context=ctx(1, 0x123456))
    w.wait(212, 2, p1, "spent", a, context=ctx(2, 0x123456))
    w.wait(212, 3, None, "never_armed", b, context=ctx(3, 0x123456))
    w.wait(212, 4, p2, "rearmed", K32[0] + 0x1234, kind="module", context=ctx(4, 0x123456))
    w.wait(340, 0, shared_child, "armed", a + 0x10, context=ctx(0, 0x654321))
    w.wait(340, 1, c1, "armed_timeout", b + 0x10, context=ctx(1, 0x654321))
    w.wait(340, 2, c1, "disarmed", a + 0x10, context=ctx(2, 0x654321))
    return w


def world_a_with(build):
    w = world_a()
    w.build = build
    return w
