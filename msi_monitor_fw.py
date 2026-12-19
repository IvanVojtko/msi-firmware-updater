#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
msi_monitor_fw.py - Linux firmware tool for MSI monitors supported by MSI Gaming Intelligence
(hidraw, Python stdlib only). The model is read from the monitor (UART "5800140", reply byte 9 =
ModelType+0x30) and looked up in msi_monitor_models.json (next to this script).

Support level per scaler family (see `models` and README.md)
  Realtek   probe + flash. Same ISP as the MPG 341CQR X36 (flashed on real hardware) and the
            X50 (vendor log). Writing is limited to Realtek scaler type 0x47 (ID regs D4/12).
            Other Realtek chips: identification only.
  Novatek   probe only (both NT684xx "400 series" and NT685xx): read-only backup of EDIDs / colour
            calibration / serial over MCU commands, then enter ISP, read the chip ID and leave
            ISP (the scaler restarts). No write path: the protocol is decoded but untested.
  MediaTek  probe only (MStar ISP over the I2C bridge): chip and SPI flash ID, model index and
            version read from the flash, optional full flash dump. No write path (untested).
  AI Care   probe + flash for the 5 models with the sensor; writing needs an EV620 (as the X36).
  MCU       version and offline file check only (no flasher).

Transport: the monitor's Nuvoton MCU, USB-HID 1462:3FA4 interface 0. Report 0x01 = MCU commands,
0x02/0x04 = Novatek ISP frames (UART/I2C link), 0x05 = I2C bridge (Realtek, MediaTek), feature
0x11 = LongCMD settings. The sensor is its own USB-HID device (VID 2CE3/36EF/EF36/E32C).

Every write command first runs the same read-only checks as the matching *-probe command, takes
(or verifies) a full flash backup, shows a summary and asks for confirmation.

Protocols: static reverse engineering of MSI Gaming Intelligence (Windows). Not an MSI tool.
WARNING: flashing firmware can brick the monitor. Use at your own risk; see README.md.

Recommended order:
  ./msi_monitor_fw.py models                                  # what this tool can do per model
  ./msi_monitor_fw.py check-files SCALER.bin SENSOR.bin       # offline, model taken from the file
  ./msi_monitor_fw.py info                                    # passive MCU queries only
  ./msi_monitor_fw.py settings-dump                           # read OSD settings (decoded on the X36)
  ./msi_monitor_fw.py scaler-probe --file SCALER.bin --dump backups/scaler_flash.bin
  ./msi_monitor_fw.py sensor-probe --file SENSOR.bin --dump backups/sensor_flash.bin
  ./msi_monitor_fw.py scaler-flash SCALER.bin --backup backups/scaler_flash.bin     # Realtek only
  ./msi_monitor_fw.py sensor-flash SENSOR.bin --backup backups/sensor_flash.bin
"""

import argparse
import fcntl
import glob
import hashlib
import json
import os
import random
import select
import shutil
import signal
import struct
import sys
import time

# --------------------------------------------------------------------------------------------
# constants
# --------------------------------------------------------------------------------------------
MON_VID, MON_PID = 0x1462, 0x3FA4
MCU_ISP_IDS = ((0x0416, 0x3F00), (0x0416, 0xA316))
EV_VIDS = (0x2CE3, 0x36EF, 0xEF36, 0xE32C)

X36_TYPE = 137                         # ModelType.MPG341CQR_QD_OLED_X36 (LongCMD map is X36-only)
SCALER_INFO_OFF = 0xF800               # Realtek: info block offset inside one scaler image
REGISTRY_FILE = 'msi_monitor_models.json'

# Realtek: (reg 0x00, reg 0x0F) -> ScalerType, exact pairs of WinIspPlugIn FUN_100196e0.
# Only type 0x47 (RTD2739 family) has its ISP register set implemented and checked here.
SCALER_IDS = {(0xD4, 0x12): 0x47, (0xD4, 0x00): 0x48, (0xD3, 0x10): 0x41, (0xD3, 0x00): 0x3F,
              (0x14, 0x30): 0x45, (0xC0, 0x01): 0x39, (0x13, 0x10): 0x3E, (0x17, 0x20): 0x52,
              (0x18, 0x10): 0x55}
RTK_WRITE_TYPES = {0x47}

# Novatek scaler chip IDs returned by ISP command A0 (MSIISPDll.dll v4_05 dispatch)
NVT_A500 = {0xA500: 'NT685xx (A500)', 0xA300: 'NT685xx (A300)', 0xA580: 'NT685xx (A580)',
            0xA100: 'NT685xx (A100)', 0xA511: 'NT685xx (A511)'}
NVT_LEGACY = {0xA390: 'NT68xxx (A390)', 0xA400: 'NT684xx (A400)', 0xA450: 'NT684xx (A450)',
              0xA515: 'NT68xxx (A515)', 0xA537: 'NT68xxx (A537)', 0xA380: 'NT68xxx (A380)',
              0xA810: 'NT68xxx (A810)', 0xA870: 'NT68xxx (A870)'}
NVT_TAG = b'\x55\xAA\x66\x99'
EDID_PORTS = {'HDMI0': 0, 'HDMI1': 1, 'DP1': 2, 'TYPEC': 3}      # read port byte = 0x30 + i

MTK_ISP, MTK_DBG = 0x49 << 1, 0x59 << 1  # MStar ISP / serial-debug slaves (8-bit addresses)
MTK_VER_OFF, MTK_PANEL_OFF, MTK_IDX_OFF = 0x412B8, 0x412F8, 0x41318

LONG_LEN = 256                         # LongCMD feature report 0x11 payload (descriptor-checked)
LONG_GET_ALL = (b'5800<00\r', b'5b001q')   # request, expected reply header: all settings
LONG_GET_BEH = (b'5800<10\r', b'5b00<1')   # request, expected reply header: enable/status mask

ISP, DBG, DDC = 0x94, 0x6A, 0x6E       # 8-bit I2C addresses
BANK = 0x10000

# Manufacturers whose status-register layout (SR1 BP bits 2..6, SR2 CMP bit 6 via 0x31,
# SR3 via 0x11 / 0x15) the tool knows. Other chips are only flashed if already unprotected.
SR_KNOWN_MFR = {0xC8: 'GigaDevice', 0xEF: 'Winbond', 0x0B: 'XTX', 0x5E: 'Zbit', 0x85: 'Puya',
                0x68: 'Boya', 0x20: 'XMC', 0x1C: 'EON'}
MFR_NAMES = {**SR_KNOWN_MFR, 0xC2: 'Macronix', 0x9D: 'ISSI', 0x01: 'Spansion/Infineon',
             0xBF: 'SST', 0xA1: 'Fudan', 0x25: 'Zetta'}

TRACE = False
LOGF = None


# --------------------------------------------------------------------------------------------
# output helpers
# --------------------------------------------------------------------------------------------
def log(msg=''):
    print(msg, flush=True)
    if LOGF:
        LOGF.write(time.strftime('%H:%M:%S ') + msg + '\n')
        LOGF.flush()


def progress(msg):
    if sys.stdout.isatty():
        sys.stdout.write('\r\033[K' + msg)
        sys.stdout.flush()
    else:
        print(msg, flush=True)


def progress_end():
    if sys.stdout.isatty():
        sys.stdout.write('\n')


def trace(direction, data):
    if TRACE:
        sys.stderr.write(f'  {direction} {len(data):3d}: {bytes(data[:72]).hex(" ")}\n')


def ok(cond, msg_ok, msg_fail):
    """Record one pre-flight check. Returns cond."""
    log(('  [ OK ] ' + msg_ok) if cond else ('  [FAIL] ' + msg_fail))
    return cond


class ToolError(Exception):
    pass


class I2CError(IOError):
    pass


# --------------------------------------------------------------------------------------------
# checksums
# --------------------------------------------------------------------------------------------
def _crc8_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        t.append(c)
    return bytes(t)


_CRC8 = _crc8_table()


def crc8(data, c=0):
    """CRC-8 poly 0x07, init 0, as computed by the Realtek scaler's HW CRC engine."""
    t = _CRC8
    for b in data:
        c = t[c ^ b]
    return c


def _crc16_table():
    t = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x8005) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
        t.append(c)
    return t


_CRC16 = _crc16_table()


def crc16_buypass(data):
    c = 0
    t = _CRC16
    for b in data:
        c = ((c << 8) & 0xFFFF) ^ t[(c >> 8) ^ b]
    return c


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def xor8(data):
    r = 0
    for b in data:
        r ^= b
    return r


# --------------------------------------------------------------------------------------------
# model registry (msi_monitor_models.json, generated from the vendor app's model tables)
# --------------------------------------------------------------------------------------------
_FAMILY = {'Realtek': 'realtek', 'MediaTek': 'mtk', 'Nuvoton': 'novatek',
           'Nuvoton_NT68500': 'novatek', 'Nuvoton_NT68500_I2C': 'novatek'}
FAMILY_NAME = {'realtek': 'Realtek', 'novatek': 'Novatek', 'mtk': 'MediaTek/MStar'}


class Model:
    """One MonitorFactory.ModelType entry of the registry."""

    def __init__(self, e):
        self.e = e
        self.name = e['name']
        self.display = e.get('display_name') or self.name
        self.type = int(e['model_type'])
        self.index = self.type + 0x30
        self.scaler = e.get('scaler')
        self.mcu = e.get('mcu')
        self.joystick = e.get('joystick')
        self.sensor = e.get('ai_sensor')
        self.edid_ports = [p for p in e.get('backup_ports') or [] if p in EDID_PORTS]

    def __repr__(self):
        return f'{self.display} (ModelType {self.type}, index 0x{self.index:02X})'

    @property
    def sensor_prefix(self):
        return self.sensor['filename_prefix'] if self.sensor else None

    def scaler_family(self, fw=None):
        """Return (family, app DeviceType, link). family: 'realtek' | 'novatek' | 'mtk' |
        'ambiguous' (diff-scaler model and no FW version given) | None (no scaler update).
        link (Novatek only): 'UART' (ISP frames in report 0x02) or 'I2C' (report 0x04)."""
        sc = self.scaler
        if not sc:
            return None, None, None
        chip, link = sc['chip'], sc.get('interface')
        dm = sc.get('diff_scaler_map')
        if dm:                                 # MPG 271QRX: first FW digit picks the scaler chip
            if not fw:
                return 'ambiguous', None, None
            d = dm.get(fw[:1])
            if not d:
                return None, None, None
            chip = d['chip']
        fam = _FAMILY.get(chip)
        if fam == 'novatek':
            link = 'I2C' if link == 'I2C' else 'UART'   # 'None' (400 series) = DLL default = UART
        return fam, chip, link

    def families(self):
        sc = self.scaler
        if not sc:
            return set()
        if sc.get('diff_scaler_map'):
            return {_FAMILY.get(d['chip']) for d in sc['diff_scaler_map'].values()}
        return {_FAMILY.get(sc['chip'])}


_REG = None


def registry():
    global _REG
    if _REG is None:
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), REGISTRY_FILE)
        try:
            with open(path) as f:
                data = json.load(f)
        except OSError as e:
            raise ToolError(f'model registry {path} not found ({e}); keep it next to this script')
        _REG = [Model(e) for e in data['models']]
    return _REG


def model_by_type(t):
    return next((m for m in registry() if m.type == t), None)


def model_by_index(idx):
    return model_by_type(idx - 0x30)


def model_by_name(s):
    norm = lambda t: ''.join(c for c in t.upper() if c.isalnum())
    k = norm(s)
    if k.isdigit():
        m = model_by_type(int(k))
        if m:
            return m
    exact = [m for m in registry() if k in (norm(m.name), norm(m.display))]
    if exact:
        return exact[0]
    part = [m for m in registry() if k and (k in norm(m.name) or k in norm(m.display))]
    if len(part) == 1:
        return part[0]
    if part:
        raise ToolError(f'model "{s}" is ambiguous: ' + ', '.join(m.display for m in part[:8]))
    raise ToolError(f'unknown model "{s}" (see `models --all`)')


def fw_gate_issues(model, cur_fw, file_ver=None, file_name=None):
    """The vendor app's scaler-file gates that depend on the running FW (as in the Windows app)."""
    issues = []
    cur = cur_fw.strip('\x00 ') if cur_fw else ''
    if model.name == 'MPG272URX_QD_OLED' and cur.isdigit() and 100 <= int(cur) <= 110:
        issues.append('the vendor app refuses scaler updates on the MPG 272URX with FW 100-110')
    prefix = (model.scaler or {}).get('filename_prefix')
    if prefix and cur[:1].isdigit():
        if file_ver and file_ver[:1].isdigit():
            if int(file_ver[0]) != int(cur) // 100:
                issues.append(f'FW generation: file version "{file_ver}" does not belong to the running '
                              f'FW generation "{cur[0]}xx" (vendor rule for this model)')
        elif file_name is not None:
            base = os.path.basename(file_name)
            if not base.upper().startswith(prefix.upper()) or not base[len(prefix):][:1] == cur[:1]:
                issues.append(f'file name must start with {prefix}{cur[0]} (vendor rule for this model)')
    if (model.scaler or {}).get('update_function') == 'SupportFirmwareUpdate_NT68500_NonBackupAndSetting':
        issues.append('the vendor app lists this model but never starts its scaler update')
    return issues


# --------------------------------------------------------------------------------------------
# sysfs / hidraw
# --------------------------------------------------------------------------------------------
def _read(path, mode='r'):
    with open(path, mode) as f:
        return f.read()


def parse_report_descriptor(d):
    """Return (uses_report_ids, {(kind, id): bytes_without_id}) for a HID report descriptor."""
    i, uses_ids = 0, False
    g = {'size': 0, 'count': 0, 'id': 0}
    stack, bits = [], {}
    while i < len(d):
        b = d[i]
        if b == 0xFE:                                   # long item
            i += 3 + (d[i + 1] if i + 1 < len(d) else 0)
            continue
        sz = (0, 1, 2, 4)[b & 3]
        val = int.from_bytes(d[i + 1:i + 1 + sz], 'little')
        i += 1 + sz
        tag = b & 0xFC
        if tag == 0x74:
            g['size'] = val
        elif tag == 0x94:
            g['count'] = val
        elif tag == 0x84:
            g['id'] = val
            uses_ids = True
        elif tag == 0xA4:
            stack.append(dict(g))
        elif tag == 0xB4 and stack:
            g = stack.pop()
        elif tag in (0x80, 0x90, 0xB0):
            k = ({0x80: 'in', 0x90: 'out', 0xB0: 'feat'}[tag], g['id'])
            bits[k] = bits.get(k, 0) + g['size'] * g['count']
    return uses_ids, {k: (v + 7) // 8 for k, v in bits.items()}


class HidNode:
    """One /dev/hidrawN with its USB topology."""

    def __init__(self, sysdir):
        self.name = os.path.basename(sysdir)
        self.path = '/dev/' + self.name
        ue = dict(l.split('=', 1) for l in _read(sysdir + '/device/uevent').split('\n') if '=' in l)
        bus, vid, pid = ue['HID_ID'].split(':')
        self.bus, self.vid, self.pid = int(bus, 16), int(vid, 16), int(pid, 16)
        self.hid_name = ue.get('HID_NAME', '')
        hid_dev = os.path.realpath(sysdir + '/device')
        intf = os.path.dirname(hid_dev)
        self.intf_num = None
        if os.path.exists(intf + '/bInterfaceNumber'):
            self.intf_num = int(_read(intf + '/bInterfaceNumber').strip(), 16)
        usbdev = os.path.dirname(intf)
        self.usb_port = os.path.basename(usbdev)                   # e.g. 5-2.4.4
        self.parent_port = os.path.basename(os.path.dirname(usbdev))  # e.g. 5-2.4
        try:
            self.devnum = int(_read(usbdev + '/devnum').strip())
        except OSError:
            self.devnum = None
        try:
            self.rdesc = _read(sysdir + '/device/report_descriptor', 'rb')
        except OSError:
            self.rdesc = b''
        self.uses_ids, self.report_sizes = parse_report_descriptor(self.rdesc)

    def __repr__(self):
        return (f'{self.path} {self.vid:04X}:{self.pid:04X} if{self.intf_num} '
                f'usb {self.usb_port} (dev {self.devnum}) "{self.hid_name}"')


def hid_nodes():
    out = []
    for d in sorted(glob.glob('/sys/class/hidraw/hidraw*')):
        try:
            n = HidNode(d)
        except (OSError, KeyError, ValueError):
            continue
        if n.bus == 3:                                       # USB only
            out.append(n)
    return out


def find_monitor_nodes():
    return [n for n in hid_nodes() if (n.vid, n.pid) == (MON_VID, MON_PID) and n.intf_num == 0]


def find_sensor_nodes(parent_port=None):
    ns = [n for n in hid_nodes() if n.vid in EV_VIDS]
    if parent_port:
        ns = [n for n in ns if n.parent_port == parent_port]
    return ns


def other_openers(devpath):
    me, res = os.getpid(), []
    for p in glob.glob('/proc/[0-9]*'):
        pid = int(p.rsplit('/', 1)[1])
        if pid == me:
            continue
        try:
            for fd in os.listdir(p + '/fd'):
                if os.readlink(f'{p}/fd/{fd}') == devpath:
                    res.append(f'{_read(p + "/comm").strip()} (pid {pid})')
                    break
        except OSError:
            pass
    return res


def _IOC(d, t, nr, size):
    return (d << 30) | (size << 16) | (t << 8) | nr


def HIDIOCSFEATURE(n):
    return _IOC(3, ord('H'), 0x06, n)


def HIDIOCGFEATURE(n):
    return _IOC(3, ord('H'), 0x07, n)


class HidDev:
    def __init__(self, path, lock=True):
        self.path = path
        self.fd = os.open(path, os.O_RDWR | os.O_CLOEXEC)
        if lock:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(self.fd)
                self.fd = None
                raise ToolError(f'{path} is locked by another instance of this tool')

    def close(self):
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = None

    def write(self, data):
        trace('>>', data)
        n = os.write(self.fd, bytes(data))
        if n != len(data):
            raise IOError(f'short HID write {n}/{len(data)}')

    def read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], max(timeout, 0))
        if not r:
            return None
        d = os.read(self.fd, 4096)
        trace('<<', d)
        return d

    def drain(self, wait=0.0):
        while select.select([self.fd], [], [], wait)[0]:
            d = os.read(self.fd, 4096)
            trace('<< (stale)', d)

    def set_feature(self, data):
        trace('F>', data)
        buf = bytearray(data)
        fcntl.ioctl(self.fd, HIDIOCSFEATURE(len(buf)), buf)

    def get_feature(self, rid, n):
        """GET_REPORT(feature rid); returns n+1 bytes, byte 0 = report ID."""
        buf = bytearray([rid]) + bytes(n)
        fcntl.ioctl(self.fd, HIDIOCGFEATURE(len(buf)), buf)
        trace('F<', buf)
        return bytes(buf)


def require_exclusive(node):
    users = other_openers(node.path)
    if users:
        raise ToolError(f'{node.path} is also open by: {", ".join(users)}. Quit that software '
                        f'(e.g. OpenRGB) first: its HID traffic would interleave with ours.')


def warn_ddc_users():
    names = []
    for p in glob.glob('/proc/[0-9]*/comm'):
        try:
            c = _read(p).strip()
        except OSError:
            continue
        if any(k in c.lower() for k in ('ddcutil', 'ddccontrol', 'openrgb', 'clightd', 'powerdevil')):
            names.append(c)
    if names:
        log(f'  [WARN] processes that may talk to the monitor (HID/DDC): {", ".join(sorted(set(names)))}')


# --------------------------------------------------------------------------------------------
# Monitor MCU (1462:3FA4 MI_00): report 0x01 commands and report 0x05 I2C bridge
# --------------------------------------------------------------------------------------------
class Monitor:
    def __init__(self, node, lock=True):
        self.node = node
        self.h = HidDev(node.path, lock)

    def close(self):
        self.h.close()

    def _read_rid(self, rid, timeout=2.0):
        end = time.monotonic() + timeout
        while True:
            r = self.h.read(end - time.monotonic())
            if r is None:
                raise TimeoutError(f'no input report 0x{rid:02X} within {timeout}s')
            if r and r[0] == rid:
                return r

    # ---- MCU commands (report 0x01) ----
    def cmd01(self, payload, fill):
        pkt = bytes([0x01]) + bytes(payload) + bytes([fill]) * (63 - len(payload))
        self.h.drain()
        self.h.write(pkt)
        return self._read_rid(0x01, 1.5)[1:]               # P[0..62]

    def b0(self):
        P = self.cmd01([0xB0], 0xFF)
        return {'aprom': P[1], 'longcmd': P[2], 'hw': P[13], 'raw': P}

    def part_number(self):
        return int.from_bytes(self.cmd01([0xB2], 0xFF)[1:5], 'big')

    def monitor_id(self):
        return int.from_bytes(self.cmd01([0xB4], 0x00)[1:5], 'little')

    def uart(self, s):
        return self.cmd01(s.encode('ascii'), 0x00)

    def fw_version(self):
        return bytes(self.uart('58001<0\r')[7:10])

    def panel_name(self):
        P = bytes(self.uart('58001?0\r'))
        n = P[7] if len(P) > 7 else 0
        return P[8:8 + n].decode('latin-1', 'replace') if 0 < n <= 40 else ''

    def identify(self):
        """Model (registry entry), running scaler FW, HW version. Raises if the scaler is silent."""
        b0 = self.b0()
        try:
            P = bytes(self.uart('5800140\r'))
        except TimeoutError:
            raise ToolError('no answer to the model query: is the monitor in standby? '
                            '(the MCU answers, the scaler does not)')
        if len(P) < 10 or P[0] != 0x35 or P[9] < 0x30:
            raise ToolError(f'unexpected model reply {P[:12].hex(" ")} (monitor in standby?)')
        r = {'index': P[9], 'type': P[9] - 0x30, 'model': model_by_index(P[9]), 'hw': b0['hw'],
             'aprom': b0['aprom'], 'longcmd': b0['longcmd']}
        try:
            r['fw'] = self.fw_version().decode('latin-1').strip('\x00')
        except (OSError, TimeoutError):
            r['fw'] = ''
        try:
            r['panel'] = self.panel_name()
        except (OSError, TimeoutError):
            r['panel'] = ''
        return r

    def raw_xfer(self, rid, payload, delay=0.0, reply=True, timeout=1.5):
        """One 64-byte output report [rid]+payload; optionally read the next input report (any ID,
        as the vendor DLLs do). Returns the raw input report (byte 0 = report ID) or None."""
        if len(payload) > 63:
            raise ValueError('payload too long')
        self.h.drain()
        self.h.write(bytes([rid]) + bytes(payload).ljust(63, b'\0'))
        if delay:
            time.sleep(delay)
        if not reply:
            return None
        r = self.h.read(timeout)
        if r is None:
            raise TimeoutError(f'no input report after output report 0x{rid:02X} {bytes(payload[:8]).hex(" ")}')
        return r

    def set_interface(self, target, tries=10):
        """MCU command E0: scaler link 0 = UART, 1 = I2C. Returns the link now in use."""
        cur = None
        for _ in range(tries):
            cur = self.cmd01([0xE0, target], 0xFF)[1]
            if cur == target:
                return cur
            time.sleep(0.1)
        raise ToolError(f'MCU did not switch the scaler link to {target} (answers {cur})')

    # ---- LongCMD (feature report 0x11, 256 bytes): the OSD settings buffer ----
    def long_xfer(self, cmd):
        """SET_FEATURE [0x11]+cmd(256), then GET_FEATURE until it succeeds (<= 2 s, 10 ms steps),
        like MSILedDll _LongCMD (FUN_103cfdc0). Returns the 256 reply bytes."""
        self.h.set_feature(bytes([0x11]) + bytes(cmd).ljust(LONG_LEN, b'\0'))
        end = time.monotonic() + 2.0
        while True:
            try:
                return self.h.get_feature(0x11, LONG_LEN)[1:]
            except OSError:
                if time.monotonic() > end:
                    raise
                time.sleep(0.01)

    def long_get(self, cmd, hdr, tries=4, pause=1.0):
        """Read-only LongCMD request; retried like Nuvoton.GetLongCMD (4 x, 1 s)."""
        last = b''
        for _ in range(tries):
            try:
                r = self.long_xfer(cmd)
                if r[:6] == hdr:
                    return r
                last = r[:8]
            except OSError as e:
                last = str(e).encode()
            time.sleep(pause)
        raise ToolError(f'LongCMD {cmd!r}: no reply with header {hdr!r} (last {last!r})')

    # ---- I2C bridge (report 0x05) ----
    def i2c_write(self, slave, sub, data=b''):
        p = bytes([sub]) + bytes(data)
        T = len(p)
        if T > 257:
            raise ValueError('I2C write too long')
        n = (T + 55) // 56
        self.h.drain()
        for i in range(n):
            pkt = bytearray(64)
            pkt[0], pkt[1], pkt[2], pkt[3] = 0x05, n, i, slave
            if i == 0:
                pkt[4], pkt[5] = T & 0xFF, T >> 8
            c = p[i * 56:(i + 1) * 56]
            pkt[8:8 + len(c)] = c
            self.h.write(pkt)
        r = self._read_rid(0x05)
        if r[6] == 0:
            raise I2CError(f'I2C NAK, write slave 0x{slave:02X} sub 0x{sub:02X} ({bytes(r[:8]).hex(" ")})')

    def i2c_read(self, slave, sub, n):
        self.i2c_write(slave, sub)
        return self.i2c_read_raw(slave, n, sub)

    def i2c_read_raw(self, slave, n, sub=None):
        """I2C read without a preceding sub-address write."""
        if not 1 <= n <= 256:
            raise ValueError('I2C read length')
        pkt = bytearray(64)
        pkt[0], pkt[1], pkt[2], pkt[3], pkt[4], pkt[5] = 0x05, 1, 0, slave | 1, n & 0xFF, n >> 8
        self.h.write(pkt)
        m = (n + 55) // 56
        out = bytearray()
        for i in range(m):
            r = self._read_rid(0x05)
            if i == 0 and (r[1] != m or r[6] == 0):
                self.h.drain(0.05)
                where = f' sub 0x{sub:02X}' if sub is not None else ''
                raise I2CError(f'I2C read NAK slave 0x{slave:02X}{where} ({bytes(r[:8]).hex(" ")})')
            out += r[8:64]
        return bytes(out[:n])


def open_monitor(path=None, lock=True, exclusive=True):
    nodes = find_monitor_nodes()
    if path:
        nodes = [n for n in nodes if n.path == path]
    if not nodes:
        raise ToolError('MSI monitor HID interface 1462:3FA4 MI_00 not found'
                        + (f' at {path}' if path else ''))
    if len(nodes) > 1:
        raise ToolError('several 1462:3FA4 monitors found, pick one with --hidraw: '
                        + ', '.join(n.path for n in nodes))
    node = nodes[0]
    if exclusive:
        require_exclusive(node)
    try:
        return Monitor(node, lock)
    except PermissionError:
        raise ToolError(f'no permission to open {node.path} (run as root or add a udev rule)')


def wait_monitor(old_devnum=None, timeout=90.0, path=None):
    """Wait until 1462:3FA4 MI_00 is back and answers 01 B0. Returns Monitor."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        nodes = find_monitor_nodes()
        if path:
            nodes = [n for n in nodes if n.path == path] or nodes
        for n in nodes:
            m = None
            try:
                m = Monitor(n)
                m.b0()
                if old_devnum is not None and n.devnum == old_devnum:
                    log(f'  monitor MCU answers again on {n.path} (USB device did not re-enumerate)')
                else:
                    log(f'  monitor MCU re-enumerated: {n}')
                return m
            except (OSError, TimeoutError, ToolError):
                if m:
                    m.close()
        time.sleep(1.0)
    raise ToolError('monitor MCU did not come back within %.0fs' % timeout)


# --------------------------------------------------------------------------------------------
# Realtek scaler ISP
# --------------------------------------------------------------------------------------------
def parse_scaler_info(blk, expect_index=None):
    """Parse the Realtek info block at image offset 0xF800. `valid` = plausible block (and, if
    expect_index is given, carrying that model index)."""
    d = {'raw': blk[:0x60]}
    ffs = 0
    d['model_index'] = None
    for i, b in enumerate(blk[:0x200]):
        if b == 0xFF:
            ffs += 1
            if ffs == 4 and i + 1 < len(blk):
                d['model_index'] = blk[i + 1]
                break
    parts = blk[:0x100].split(b'\xff')
    txt = lambda b: b.decode('latin-1', 'replace')
    d['version'] = txt(blk[0:3])
    d['model'] = txt(parts[2]) if len(parts) > 2 else ''
    d['panel'] = txt(parts[3]) if len(parts) > 3 else ''
    d['chip'] = txt(parts[5]) if len(parts) > 5 else ''
    d['valid'] = (blk[0:3].isdigit() and d['model_index'] is not None and d['chip'].startswith('RTD')
                  and (expect_index is None or d['model_index'] == expect_index))
    return d


def fmt_info(d):
    return (f'version "{d["version"]}", model "{d["model"]}", panel "{d["panel"]}", '
            f'chip "{d["chip"]}", model index '
            + (f'0x{d["model_index"]:02X}' if d['model_index'] is not None else 'n/a'))


class Scaler:
    def __init__(self, mon):
        self.m = mon
        self.page = None
        self.in_isp = False
        self.read_variant = 0     # 0 = vendor: address-1 + 1 dummy byte; 1 = plain

    # ---- XFR / paged registers via ISP slave 0x94 (debug mode 2) ----
    def wx(self, r, v):
        self.m.i2c_write(ISP, r, bytes([v & 0xFF]))

    def rx(self, r):
        return self.m.i2c_read(ISP, r, 1)[0]

    def bx(self, r, andm, orm):
        self.wx(r, (self.rx(r) & andm) | orm)

    def poll(self, r, mask, val, n=20000, delay=0.002):
        errs = 0
        for _ in range(n):
            try:
                v = self.rx(r)
            except (I2CError, TimeoutError):
                errs += 1
                if errs > 5:
                    raise
                continue
            if (v & mask) == (val & mask):
                return v
            time.sleep(delay)
        raise ToolError(f'timeout polling XFR FF{r:02X} for mask 0x{mask:02X} == 0x{val & mask:02X}')

    def _page(self, pg):
        if pg != 0xFF and pg != self.page:
            self.m.i2c_write(ISP, 0xF4, b'\x9F')
            self.m.i2c_write(ISP, 0xF5, bytes([pg]))
            self.page = pg

    def wreg(self, a, v):
        pg, r = a >> 8, a & 0xFF
        self._page(pg)
        if pg == 0xFF:
            return self.wx(r, v)
        self.m.i2c_write(ISP, 0xF4, bytes([r]))
        self.m.i2c_write(ISP, 0xF5, bytes([v]))

    def rreg(self, a):
        pg, r = a >> 8, a & 0xFF
        self._page(pg)
        if pg == 0xFF:
            return self.rx(r)
        self.m.i2c_write(ISP, 0xF4, bytes([r]))
        return self.m.i2c_read(ISP, 0xF5, 1)[0]

    def wregbit(self, a, andm, orm):
        self.wreg(a, (self.rreg(a) & andm) | orm)

    # ---- handshake with the running firmware ----
    def ca(self, cmd, n, retries=10):
        last = None
        for _ in range(retries):
            try:
                self.m.i2c_write(DBG, 0xCA, bytes([cmd]))
                time.sleep(0.2)
                r = self.m.i2c_read(DBG, 0xCA, n)
                if r[0] == 0xCA:
                    return r
                last = f'reply {r.hex(" ")}'
            except (I2CError, TimeoutError) as e:
                last = str(e)
        raise ToolError(f'scaler debug command CA {cmd:02X} failed: {last}')

    def enable_channel(self, retries=10):
        r = self.ca(0x01, 2, retries)
        if r[1] != 0x00:
            raise ToolError(f'CA 01 (enable ISP channel) answered {r.hex(" ")}, expected CA 00')

    def handshake(self):
        try:
            self.enable_channel(retries=2)
            log('  debug slave 0x6A answered directly')
            return
        except ToolError:
            pass
        log('  0x6A silent -> DDC/CI switch to debug mode (6E: 71 81 AA 34)')
        self.m.i2c_write(DDC, 0x71, bytes([0x81, 0xAA, 0x6E ^ 0x71 ^ 0x81 ^ 0xAA]))
        time.sleep(0.2)
        self.m.i2c_read(DBG, 0x23, 1)
        self.enable_channel()

    def layout(self):
        r = self.ca(0x02, 5)
        start, size = r[1] | (r[2] << 8), r[3]
        r4 = self.ca(0x04, 5)
        flag = int.from_bytes(r4[1:5], 'big')
        return start, size, flag, r, r4

    def enter_isp(self):
        self.m.i2c_write(DBG, 0x71, b'\x01')
        try:
            self.m.i2c_read(DDC, 0x23, 1)
        except I2CError:
            pass
        self.page = None
        for _ in range(20):
            self.wx(0x6F, 0x81)
            self.in_isp = True            # from here on a reset is needed to leave
            if self.rx(0x6F) & 0x80:
                break
            time.sleep(0.001)
        else:
            raise ToolError('scaler did not enter ISP mode (XFR 6F bit7 never set)')
        id0, id1 = self.rreg(0x0000), self.rreg(0x000F)
        v77 = self.rx(0x77)
        self.wx(0x77, v77 & 0xDF)
        return id0, id1, v77

    def wp_pin_high(self):
        self.wregbit(0x109B, 0xF0, 0x01)
        self.wregbit(0x223B, 0xFE, 0x01)

    def reset(self):
        """Reset the scaler (XFR EE bit1). The USB side of the monitor may drop out."""
        try:
            self.rreg(0x0000)
            self.rreg(0x000F)
        except Exception:
            pass
        try:
            v = self.rx(0xEE)
            self.wx(0xEE, (v & 0xFD) | 0x02)
        except (OSError, TimeoutError, I2CError):
            pass                                   # expected: the device disconnects
        self.in_isp = False

    # ---- SPI flash common-instruction engine ----
    def jedec(self):
        self.wx(0x60, 0x46); self.wx(0x61, 0x9F); self.wx(0x60, 0x47)
        self.poll(0x60, 0x01, 0)
        jid = bytes(self.rx(r) for r in (0x67, 0x68, 0x69))
        self.wx(0x60, 0x5A); self.wx(0x61, 0xAB)
        self.wx(0x64, 0); self.wx(0x65, 0); self.wx(0x66, 0)
        self.wx(0x60, 0x5B)
        self.poll(0x60, 0x01, 0)
        return jid, self.rx(0x67)

    def read_sr(self, op):
        self.wx(0x60, 0x42); self.wx(0x61, op); self.wx(0x60, 0x43)
        self.poll(0x60, 0x01, 0)
        return self.rx(0x67)

    def read_srs(self):
        return [self.read_sr(op) for op in (0x05, 0x35, 0x15)]

    def write_sr(self, op, val):
        self.wx(0x60, 0x68); self.wx(0x61, op); self.wx(0x64, val); self.wx(0x60, 0x69)
        self.poll(0x60, 0x01, 0)
        self.poll_wip()

    def poll_wip(self, timeout=5.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if not self.read_sr(0x05) & 0x01:
                return
            time.sleep(0.005)
        raise ToolError('SPI flash stays busy (WIP)')

    def _addr(self, a):
        self.wx(0x64, (a >> 16) & 0xFF); self.wx(0x65, (a >> 8) & 0xFF); self.wx(0x66, a & 0xFF)

    def hwcrc(self, start, n):
        e = start + n - 1
        self._addr(start)
        self.wx(0x72, (e >> 16) & 0xFF); self.wx(0x73, (e >> 8) & 0xFF); self.wx(0x74, e & 0xFF)
        self.bx(0x6F, 0xFF, 0x04)
        self.poll(0x6F, 0x04, 0)
        return self.rx(0x75)

    def read(self, addr, n):
        if self.read_variant == 0:
            self._addr((addr - 1) & 0xFFFFFF)
        else:
            self._addr(addr)
        self.wx(0x6A, 0x03)
        self.wx(0x6C, self.rx(0x6C) & 0x3F)
        if self.read_variant == 0:
            self.m.i2c_read(ISP, 0x70, 1)          # dummy byte (addr-1)
        out = bytearray()
        while len(out) < n:
            out += self.m.i2c_read(ISP, 0x70, min(256, n - len(out)))
        return bytes(out)

    def read_verified(self, addr, n, tries=3):
        """Read and check against the scaler's hardware CRC-8 of the same range."""
        for _ in range(tries):
            d = self.read(addr, n)
            if crc8(d) == self.hwcrc(addr, n):
                return d
        raise ToolError(f'flash read at 0x{addr:06X}+0x{n:X} does not match the HW CRC')

    def calibrate_read(self, addr):
        """Find which read framing matches the HW CRC (read-only)."""
        hw = self.hwcrc(addr, 256)
        for v in (0, 1):
            self.read_variant = v
            if crc8(self.read(addr, 256)) == hw:
                return v
        self.read_variant = 0
        return None

    def erase64k(self, bank):
        self._addr(bank << 16)
        self.wx(0x60, 0xB8); self.wx(0x61, 0xD8); self.wx(0x60, 0xB9)
        self.poll(0x60, 0x01, 0)
        self.poll_wip()
        c = self.hwcrc(bank << 16, BANK)
        if c != 0xDE:
            raise ToolError(f'bank 0x{bank:02X} erase verify failed (HW CRC 0x{c:02X}, expected 0xDE)')

    def erase4k(self, addr):
        addr &= ~0xFFF
        self._addr(addr)
        self.wx(0x60, 0xB8); self.wx(0x61, 0x20); self.wx(0x60, 0xB9)
        self.poll(0x60, 0x01, 0)
        self.poll_wip()
        c = self.hwcrc(addr, 0x1000)
        if c != 0x09:
            raise ToolError(f'sector 0x{addr:06X} erase verify failed (HW CRC 0x{c:02X}, expected 0x09)')

    def program(self, addr, data, cb=None):
        self.wx(0x6D, 0x02)
        a, i, first = addr, 0, True
        while i < len(data):
            n = min(256 - (a & 0xFF), len(data) - i)
            chunk = data[i:i + n]
            if chunk.count(0xFF) != n:
                self.poll(0x6F, 0x10, 0x10)
                self.wx(0x71, n - 1)
                self.m.i2c_write(ISP, 0x70, chunk)
                self.poll(0x6F, 0x20, 0)
                self._addr(a)
                self.bx(0x6F, 0xFF, 0x20)
                if first:
                    self.poll(0x6F, 0x20, 0)
                    if self.hwcrc(a, n) != crc8(chunk):
                        raise ToolError(f'first page at 0x{a:06X} verify failed')
                    first = False
            a += n
            i += n
            if cb:
                cb(i)
        self.poll(0x6F, 0x20, 0)
        if self.hwcrc(addr, len(data)) != crc8(data):
            raise ToolError(f'program verify failed at 0x{addr:06X}+0x{len(data):X}')


def flash_capacity(jid):
    code = jid[2]
    return (1 << code) if 0x10 <= code <= 0x1A else None


def scaler_slots(start, size):
    """Return (target_start, running_start) for the dual-image layout, or None if unknown."""
    if start == 2:
        return 2, 2 + size
    if start == 2 + size:
        return start, 2
    return None


# --------------------------------------------------------------------------------------------
# file checks
# --------------------------------------------------------------------------------------------
def nvt_tag(img, name):
    """Novatek file tag 55 AA 66 99 <name>: return the offset just after the name, or None."""
    i = img.find(NVT_TAG + name)
    return None if i < 0 else i + 4 + len(name)


def detect_file(img, path=''):
    """Guess what a firmware file is. Returns (kind, model_index or None):
    kind = 'sensor' | 'novatek' | 'realtek' | 'mtk' | 'mcu' | None."""
    if img[:2] == b'MT':
        return 'sensor', None
    o = nvt_tag(img, b'UART')
    if o is not None and o < len(img):
        return 'novatek', img[o]
    if len(img) >= SCALER_INFO_OFF + 0x200:
        inf = parse_scaler_info(img[SCALER_INFO_OFF:SCALER_INFO_OFF + 0x200])
        if inf['valid']:
            return 'realtek', inf['model_index']
    if len(img) >= MTK_IDX_OFF + 0x20 and img[MTK_IDX_OFF] not in (0, 0xFF) \
            and b'FW' in img[MTK_VER_OFF:MTK_VER_OFF + 0x20]:
        return 'mtk', img[MTK_IDX_OFF]
    i = img.find(b'Inde')
    if 0 <= i < len(img) - 4 and len(img) <= 0x80000:
        return 'mcu', img[i + 4]
    return None, None


def _file_model(idx, model, kind, say):
    """Resolve the model a scaler/MCU file is for and check it against `model` (if given)."""
    fm = model_by_index(idx) if idx is not None else None
    good = ok(fm is not None, f'file model index 0x{idx:02X} = {fm}' if fm else '',
              f'file model index {idx if idx is None else hex(idx)} is not a known MSI model')
    if model is not None and fm is not None:
        good &= ok(fm.type == model.type, f'file is for {model.display}',
                   f'file is for {fm.display}, not {model.display}: wrong model')
    m = model or fm
    if m is not None and kind != 'mcu':
        fams = m.families()
        good &= ok(kind in fams, f'{FAMILY_NAME[kind]} image fits this model',
                   f'{m.display} uses a {"/".join(FAMILY_NAME.get(f, "?") for f in fams if f) or "no"} '
                   f'scaler, not {FAMILY_NAME[kind]}')
    return m, good


def check_scaler_file(path, quiet=False, model=None):
    """Realtek scaler image (info block at 0xF800, HW version 2 layout)."""
    img = _read(path, 'rb')
    say = (lambda m: None) if quiet else log
    say(f'Realtek scaler file {path}')
    say(f'  size {len(img)} B, sha256 {sha256(img)}')
    good = True
    good &= ok(len(img) >= BANK and len(img) % BANK == 0,
               f'{len(img) // BANK} banks of 64 KiB', 'size is not a whole number of 64 KiB banks')
    if len(img) < SCALER_INFO_OFF + 0x200:
        raise ToolError('scaler file too small')
    info = parse_scaler_info(img[SCALER_INFO_OFF:SCALER_INFO_OFF + 0x200])
    say('  info block: ' + fmt_info(info))
    good &= ok(info['valid'], 'info block valid (3-digit version, model index, chip "RTD…")',
               'no valid Realtek info block at 0xF800 - not a Realtek scaler image')
    m, g = _file_model(info['model_index'], model, 'realtek', say)
    good &= g
    if m is not None:
        good &= ok(b'Inde' + bytes([m.index]) not in img, 'not an MCU image',
                   'looks like an MCU image ("Inde" marker present)')
    nonff = [i for i in range(len(img) // BANK) if img[i * BANK:(i + 1) * BANK].strip(b'\xff')]
    say(f'  non-empty banks: {nonff}')
    if not good:
        raise ToolError('scaler file failed its checks')
    return img, info, m


def check_novatek_file(path, model=None, panel=None):
    """Novatek scaler image: tags 55 AA 66 99 UART/FWVER/PANEL (vendor checks, offline)."""
    img = _read(path, 'rb')
    log(f'Novatek scaler file {path}')
    log(f'  size {len(img)} B ({len(img) / 1048576:.2f} MiB), sha256 {sha256(img)}')
    o = nvt_tag(img, b'UART')
    good = ok(o is not None, '"UART" model tag present', 'no 55 AA 66 99 "UART" tag - not a Novatek image')
    if o is None:
        raise ToolError('scaler file failed its checks')
    m, g = _file_model(img[o], model, 'novatek', log)
    good &= g
    v = nvt_tag(img, b'FWVER')
    info: dict = {'version': None, 'panel': None}
    if v is not None:
        info['version'] = f'{img[v]:02X}.{img[v + 1]:02X}'
        log(f'  FWVER tag: version byte 0x{img[v]:02X}, revision 0x{img[v + 1]:02X} '
            f'(raw byte or ASCII digit is not known)')
    p = nvt_tag(img, b'PANEL')
    if p is not None:
        n = img[p]
        info['panel'] = img[p + 1:p + 1 + n].decode('latin-1', 'replace')
        log(f'  PANEL tag: "{info["panel"]}"')
    tags = [t.decode() for t in (b'FE2P', b'DAO', b'DLEN', b'WP', b'DUALFW') if NVT_TAG + t in img]
    log(f'  other tags: {", ".join(tags) or "none"}')
    if m is not None and (m.scaler or {}).get('panel_name_check'):
        good &= ok(info['panel'] is not None, 'panel tag present (required for this model)',
                   'this model needs a PANEL tag in the file')
        if panel is not None and info['panel'] is not None:
            good &= ok(info['panel'] == panel, f'panel "{panel}" matches the monitor',
                       f'file panel "{info["panel"]}" != monitor panel "{panel}"')
    if not good:
        raise ToolError('scaler file failed its checks')
    return img, info, m


def check_mtk_file(path, model=None):
    """MediaTek scaler image: raw flash image, metadata at fixed offsets (HW version 3)."""
    img = _read(path, 'rb')
    log(f'MediaTek scaler file {path}')
    log(f'  size {len(img)} B ({len(img) / 1048576:.2f} MiB), sha256 {sha256(img)}')
    good = ok(len(img) >= MTK_IDX_OFF + 0x20, 'large enough for the metadata at 0x412B8..0x41338',
              'file too small for a MediaTek image')
    if not good:
        raise ToolError('scaler file failed its checks')
    m, g = _file_model(img[MTK_IDX_OFF], model, 'mtk', log)
    good &= g
    info = mtk_meta(img[MTK_VER_OFF:MTK_IDX_OFF + 1], MTK_VER_OFF)
    log(f'  version "{info["version"]}", panel "{info["panel"]}"')
    good &= ok(bool(info['panel']), 'panel name present (vendor check)', 'panel name at 0x412F8 is empty')
    if len(img) > 0x500000:
        log('  [WARN] image reaches past 0x500000 (colour calibration area per the vendor DLL); '
            'the vendor flow does not preserve it')
    if not good:
        raise ToolError('scaler file failed its checks')
    return img, info, m


def mtk_meta(blk, base):
    """Parse version / panel / model index from bytes starting at flash or file offset `base`."""
    vb = blk[MTK_VER_OFF - base:MTK_VER_OFF - base + 0x20]
    i = vb.find(b'FW')
    ver = ''
    if i >= 0:
        ver = vb[i + 3:].split(b'\0')[0].decode('latin-1', 'replace')
    pb = blk[MTK_PANEL_OFF - base:MTK_PANEL_OFF - base + 0x20]
    return {'version': ver, 'panel': pb.split(b'\0')[0].decode('latin-1', 'replace').strip('\xff'),
            'index': blk[MTK_IDX_OFF - base]}


def check_mcu_file(path, model=None):
    img = _read(path, 'rb')
    log(f'MCU (Nuvoton NuMicro APROM) file {path}')
    log(f'  size {len(img)} B, sha256 {sha256(img)}')
    i = img.find(b'Inde')
    good = ok(i >= 0, '"Inde" model marker present', 'no "Inde" marker - not an MCU image')
    if i < 0:
        raise ToolError('MCU file failed its checks')
    m, g = _file_model(img[i + 4], model, 'mcu', log)
    good &= g
    if m is not None:
        good &= ok(bool(m.mcu), 'the vendor app offers MCU updates for this model',
                   'the vendor app has no MCU update for this model')
    log('  (this tool does not flash the MCU)')
    if not good:
        raise ToolError('MCU file failed its checks')
    return img, m


def sensor_models():
    return [m for m in registry() if m.sensor]


def check_sensor_file(path, quiet=False, model=None):
    img = _read(path, 'rb')
    say = (lambda m: None) if quiet else log
    say(f'Sensor file {path}')
    say(f'  size {len(img)} B, sha256 {sha256(img)}')
    good = True
    good &= ok(len(img) >= 0x20000, 'size >= 128 KiB (one bank)', 'file smaller than 128 KiB')
    if len(img) < 0x20000:
        raise ToolError('sensor file too small')
    good &= ok(img[0:2] == b'MT', '"MT" magic', 'missing "MT" magic at offset 0')
    base = os.path.basename(path).upper()
    fm = next((m for m in sensor_models() if base.startswith(m.sensor_prefix.upper())), None)
    if model is not None:
        good &= ok(bool(model.sensor), f'{model.display} has an AI Care sensor',
                   f'the vendor app has no AI Care sensor update for {model.display}')
    want = model if model is not None and model.sensor else fm
    if want is not None:
        good &= ok(base.startswith(want.sensor_prefix.upper()),
                   f'file name starts with {want.sensor_prefix} ({want.display})',
                   f'file name must start with {want.sensor_prefix} (vendor app rule for {want.display})')
    else:
        good &= ok(False, '', 'file name matches no sensor model prefix ('
                   + ', '.join(m.sensor_prefix for m in sensor_models()) + ')')
    if len(img) >= 0x40000:
        ok(img[:0x20000] == img[0x20000:0x40000], 'both 128 KiB halves identical',
           'halves differ (only the first half is used)')
    cstart, clen = struct.unpack_from('>II', img, 0xFF0)
    ccrc = struct.unpack_from('>H', img, 0xFFB)[0]
    calc = crc16_buypass(img[cstart:cstart + clen]) if cstart + clen <= 0x5000 else None
    good &= ok(calc == ccrc, f'code CRC-16 0x{ccrc:04X} over 0x{cstart:X}+0x{clen:X}',
               f'code CRC-16 mismatch (stored 0x{ccrc:04X}, computed {calc})')
    wcrc = struct.unpack_from('>H', img, 0x90E6)[0]
    wcalc = crc16_buypass(img[0xA000:0xA000 + 0x15FF4])
    good &= ok(wcalc == wcrc, f'weight CRC-16 0x{wcrc:04X}',
               f'weight CRC-16 mismatch (stored 0x{wcrc:04X}, computed 0x{wcalc:04X})')
    v = img[0xFD0:0xFDD]
    say(f'  version block: {v[0]}.{v[1]}.{v[2]}  build "{v[5:13].decode("latin-1")}"')
    if not good:
        raise ToolError('sensor file failed its checks')
    return img


def sensor_file_version(img):
    return f'{img[0xFD0]}.{img[0xFD1]}.{img[0xFD2]}'


# --------------------------------------------------------------------------------------------
# EV620 AI Care sensor
# --------------------------------------------------------------------------------------------
class EVSensor:
    RID = 0x0E

    def __init__(self, node):
        self.node = node
        self.h = HidDev(node.path)
        fl = node.report_sizes.get(('feat', self.RID))
        self.feat_len = (fl + 1) if fl else 64
        # tag position in the input report: 3 with a report-ID byte, 2 without
        self.tagpos = 3 if node.uses_ids else 2
        self.detected = False

    def close(self):
        self.h.close()

    def _pkt(self, op, addr, data, rdlen):
        tag = random.randrange(255)
        pkt = bytearray(self.feat_len)
        pkt[0], pkt[1], pkt[3] = self.RID, op, tag
        struct.pack_into('<I', pkt, 4, addr & 0xFFFFFFFF)
        if (addr & 0xFFFFFF00) == 0xFFFFFF00:
            pkt[2] = addr & 0xFF
            off = 4
        else:
            pkt[2] = len(data) or rdlen
            off = 8
        if off + len(data) > len(pkt):
            raise ValueError('sensor payload too long')
        pkt[off:off + len(data)] = data
        return pkt, tag

    def cmd(self, op, addr, data=b'', rdlen=0, tries=5, timeout=3.0):
        last = None
        for _ in range(tries):
            pkt, tag = self._pkt(op, addr, data, rdlen)
            self.h.drain()
            try:
                self.h.set_feature(pkt)
            except OSError as e:
                if op == 0xFF:
                    return b''
                last = e
                time.sleep(0.01)
                continue
            if op == 0xFF:
                return b''
            end = time.monotonic() + timeout
            while True:
                r = self.h.read(end - time.monotonic())
                if r is None:
                    last = 'timeout'
                    break
                if self.detected:
                    if len(r) > self.tagpos and r[self.tagpos] == tag:
                        d = r[self.tagpos + 1:self.tagpos + 1 + rdlen]
                        if len(d) < rdlen:
                            raise ToolError('short sensor reply')
                        return bytes(d)
                else:                                       # detection: accept either layout
                    for tp in (3, 2):
                        if len(r) > tp and r[tp] == tag:
                            self._seen = (tp, r)
                            return bytes(r[tp + 1:tp + 1 + rdlen])
        raise ToolError(f'sensor command 0x{op:02X} @0x{addr & 0xFFFFFFFF:X} failed: {last}')

    def detect_layout(self):
        """Read the chip ID and work out whether replies carry a report-ID byte."""
        seen = []
        for _ in range(4):
            self.detected = False
            self.cmd(0x00, 0x2003C, rdlen=2)
            tp, r = self._seen
            seen.append((tp, bytes(r[tp + 1:tp + 3])))
        good = [s for s in seen if s[1] in (b'\x20\x06', b'\x20\x08', b'\x10\x06')]
        tps = {s[0] for s in good}
        if len(good) < 3 or len(tps) != 1:
            raise ToolError(f'cannot determine sensor reply layout from chip-ID reads: {seen}')
        self.tagpos = tps.pop()
        self.detected = True
        return self.tagpos, good[0][1]

    def rd(self, a, n):
        out = b''
        for i in range(0, n, 32):
            out += self.cmd(0x00, a + i, rdlen=min(32, n - i))
        return out

    def wr(self, a, d):
        for i in range(0, len(d), 32):
            self.cmd(0x01, a + i, d[i:i + 32])

    def timer1(self, on):
        v = self.rd(0xF0008, 1)[0]
        nv = (v | 1) if on else (v & 0xFE)
        if nv != v:
            self.wr(0xF0008, bytes([nv]))
            time.sleep(0.22)
        return v & 1

    def flash_read(self, a, n, cb=None):
        out = bytearray()
        for i in range(0, n, 32):
            out += self.cmd(0x02, a + i, rdlen=min(32, n - i))
            if cb and (i & 0xFFF) == 0:
                cb(i)
        return bytes(out)

    def special(self, op, p, payload=b'', timeout=3.0):
        return self.cmd(op, 0xFFFFFF00 | p, payload, timeout=timeout)

    def erase(self, a, nsec):
        # long erases may take longer than the SDK's 3 s; wait instead of re-sending
        self.special(0x18, nsec, struct.pack('<I', a), timeout=15.0)

    def program(self, a, buf, cb=None):
        i = 0
        while i < len(buf):
            n = min(0x100 - ((a + i) & 0xFF), 48, len(buf) - i)
            self.cmd(0x03, a + i, buf[i:i + n], tries=3)
            i += n
            if cb and (i % 0x1000) < 48:
                cb(i)

    def version_info(self):
        vi = self.rd(0x14000, 0x19)
        wv = self.rd(0x14006, 16)
        wv = bytes(b for b in wv if 0 < b <= 0x7A).decode('ascii', 'replace')
        fw = f'{vi[3]:X}.{vi[4]:x}.{vi[5]:x}.{vi[0x17]:02X}{vi[0x18]:02X}'
        return {'raw': vi, 'fw': fw, 'fw_running': any(vi[3:6]), 'mode': vi[0x16], 'weights': wv}

    def reset(self, stay_rom=False):
        self.special(0xFF, 0xBB if stay_rom else 0x00)
        time.sleep(0.25)


def wait_for_sensor(seconds):
    if not seconds or find_sensor_nodes():
        return
    log(f'Waiting up to {seconds}s for the AI Care sensor to appear on USB '
        f'(toggle the AI sensor feature in the OSD)...')
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        ns = find_sensor_nodes()
        if ns:
            # the first attach after a monitor boot often dies within ~1 s: require 1.5 s stability
            first = {(n.usb_port, n.devnum) for n in ns}
            log(f'  sensor appeared: {ns[0]}')
            time.sleep(1.5)
            if first & {(n.usb_port, n.devnum) for n in find_sensor_nodes()}:
                return
            log('  ...gone again, waiting for the next attach')
        time.sleep(0.05)
    raise ToolError('sensor did not appear')


def open_sensor(mon_parent_port=None, path=None, quiet=False):
    nodes = find_sensor_nodes()
    if path:
        nodes = [n for n in nodes if n.path == path]
    if mon_parent_port:
        same = [n for n in nodes if n.parent_port == mon_parent_port]
        if same:
            nodes = same
    # prefer nodes with feature report 0x0E
    nodes.sort(key=lambda n: ('feat', EVSensor.RID) not in n.report_sizes)
    if not nodes:
        raise ToolError('AI Care sensor not found on USB (VID 2CE3/36EF/EF36/E32C). '
                        'Enable the AI sensor features in the monitor OSD and re-plug USB.')
    errs = []
    for n in nodes:
        drv = os.path.realpath(f'/sys/class/hidraw/{n.name}/device/driver')
        if 'sensor' in os.path.basename(drv):
            log(f'  [WARN] {n.path} is bound to kernel driver {os.path.basename(drv)}; it may power the '
                f'sensor down and make it drop off USB. Blacklist hid_sensor_hub (see --help).')
        try:
            require_exclusive(n)
            s = EVSensor(n)
        except (OSError, ToolError) as e:
            errs.append(f'{n.path}: {e}')
            continue
        try:
            tp, chip = s.detect_layout()
            if not quiet:
                log(f'  sensor node {n}')
                log(f'  report descriptor uses report IDs: {n.uses_ids}; feature 0x0E length '
                    f'{s.feat_len}; reply tag at byte {tp} -> replies '
                    f'{"DO" if tp == 3 else "do NOT"} start with a report-ID byte')
            return s
        except (OSError, ToolError) as e:
            errs.append(f'{n.path}: {e}')
            s.close()
    raise ToolError('no sensor node answered: ' + '; '.join(errs))


def wait_sensor_reenum(old, timeout=20.0):
    """After a sensor reset: wait for a node on the same USB port with a new devnum."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        time.sleep(0.2)
        for n in find_sensor_nodes():
            if n.usb_port == old.usb_port and n.devnum != old.devnum:
                time.sleep(0.3)
                try:
                    return open_sensor(path=n.path, quiet=True)
                except (OSError, ToolError):
                    continue
    raise ToolError('sensor did not re-enumerate after reset')


# --------------------------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------------------------
def cmd_check_files(a):
    model = model_by_name(a.model) if a.model else None
    if model:
        log(f'Checking against {model}')
    bad = 0
    for p in a.files:
        kind, idx = detect_file(_read(p, 'rb'), p)
        try:
            if kind == 'sensor':
                check_sensor_file(p, model=model)
            elif kind == 'realtek':
                check_scaler_file(p, model=model)
            elif kind == 'novatek':
                check_novatek_file(p, model=model)
            elif kind == 'mtk':
                check_mtk_file(p, model=model)
            elif kind == 'mcu':
                check_mcu_file(p, model=model)
            else:
                raise ToolError(f'{p}: not recognised (no Realtek info block, Novatek tag, MediaTek '
                                f'metadata, "Inde" MCU marker or "MT" sensor magic)')
        except ToolError as e:
            log(f'ERROR: {e}')
            bad += 1
        log()
    return 1 if bad else 0


def describe_support(m, fw=None):
    """One line per update target: what this tool does for model m."""
    out = []
    fam, chip, link = m.scaler_family(fw)
    if fam == 'realtek':
        out.append('scaler: Realtek - probe + flash (write needs scaler type 0x47)')
    elif fam == 'novatek':
        out.append(f'scaler: Novatek ({chip}, {link} link) - probe only (protocol decoded, untested)')
    elif fam == 'mtk':
        out.append('scaler: MediaTek/MStar - probe + flash dump only (protocol decoded, untested)')
    elif fam == 'ambiguous':
        out.append('scaler: Novatek or Realtek depending on the running FW ("1xx" = Realtek)')
    else:
        out.append('scaler: no update in the vendor app')
    if m.scaler:
        out += [f'        note: {i}' for i in fw_gate_issues(m, fw or '')]
    out.append('MCU:    ' + ('vendor app updates it; this tool: version + file check only' if m.mcu
                             else 'no update in the vendor app'))
    if m.sensor:
        out.append(f'sensor: AI Care sensor probe + flash (EV620), file prefix {m.sensor_prefix}')
    if m.joystick:
        out.append('joystick: Fintek navi-key chips - not supported (wire format not decoded)')
    return out


def cmd_models(a):
    rows = [m for m in registry() if a.all or m.scaler or m.mcu or m.sensor]
    log(f'{"model":28s} {"code":>4s} {"idx":>4s}  {"scaler (link)":24s} {"this tool":18s} MCU sensor joy')
    for m in sorted(rows, key=lambda m: m.type):
        fams = sorted(f for f in m.families() if f)
        fam, chip, link = m.scaler_family('0' if len(fams) > 1 else None)
        if len(fams) > 1:
            sc, tool = 'Novatek/Realtek (by FW)', 'probe / flash'
        elif fam == 'novatek':
            sc, tool = f'Novatek {"NT684xx" if chip == "Nuvoton" else "NT685xx"} ({link})', 'probe'
        elif fam:
            sc, tool = FAMILY_NAME[fam], {'realtek': 'probe + flash', 'mtk': 'probe + dump'}[fam]
        else:
            sc, tool = '-', '-'
        log(f'{m.display[:28]:28s} {m.type:4d} 0x{m.index:02X}  {sc:24s} {tool:18s} '
            f'{"Y" if m.mcu else "-":3s} {"Y" if m.sensor else "-":6s} {"Y" if m.joystick else "-"}')
    log(f'{len(rows)} models. Realtek flash is limited to scaler type 0x47; Novatek and MediaTek are '
        f'probe-only until someone tests them. Details: README.md')
    return 0


def cmd_info(a):
    log('USB/HID devices')
    mons = find_monitor_nodes()
    for n in mons:
        log(f'  monitor : {n}')
        log(f'            parent hub port {n.parent_port}; report IDs {n.uses_ids}; '
            f'sizes {dict(sorted(n.report_sizes.items(), key=str))}')
    for n in hid_nodes():
        if (n.vid, n.pid) in MCU_ISP_IDS:
            log(f'  !! MCU in ISP/LDROM mode: {n}')
    sens = find_sensor_nodes()
    for n in sens:
        log(f'  sensor  : {n}  parent {n.parent_port}  report IDs {n.uses_ids}')
    if not sens:
        log('  sensor  : not present on USB')
    if not mons:
        raise ToolError('monitor not found')
    m = open_monitor(a.hidraw, exclusive=False)
    users = other_openers(m.node.path)
    if users:
        log(f'  [WARN] {m.node.path} also open by {", ".join(users)}')
    try:
        log('Monitor MCU (passive queries)')
        b0 = m.b0()
        log(f'  01 B0: MCU APROM version 0x{b0["aprom"]:02X} ("{b0["aprom"] >> 4}.{b0["aprom"] & 0xF}"), '
            f'LongCMD {b0["longcmd"]}, HW version {b0["hw"]}')
        log(f'         raw {bytes(b0["raw"][:16]).hex(" ")}')
        pn = m.part_number()
        log(f'  01 B2: MCU part number 0x{pn:08X}'
            + ('  (NUC126x)' if pn & 0xFFFFFF00 == 0x01205200 else ''))
        log(f'  01 B4: monitor ID 0x{m.monitor_id():08X}')
        for name, c in (('model', '5800140\r'), ('UART protocol', '5800150\r'),
                        ('FW version', '58001<0\r'), ('panel', '58001?0\r')):
            P = bytes(m.uart(c))
            log(f'  UART {name:13s} {c[:-1]!r:12s}: {P[:24].hex(" ")}  "{P[:24].decode("latin-1").rstrip(chr(0))!s}"')
        log(f'  scaler FW version (UART, bytes 7..9): "{m.fw_version().decode("latin-1")}"')
        ident = m.identify()
        md = ident['model']
        log('Model')
        if md is None:
            log(f'  model index 0x{ident["index"]:02X} (ModelType {ident["type"]}) is not in the registry')
        else:
            log(f'  {md}, running scaler FW "{ident["fw"]}", panel "{ident["panel"]}", '
                f'HW version {ident["hw"]}')
            for line in describe_support(md, ident['fw']):
                log('  ' + line)
    finally:
        m.close()
    if sens and a.sensor:
        log('AI Care sensor (register reads only)')
        s = open_sensor(mons[0].parent_port)
        try:
            vi = s.version_info()
            log(f'  firmware {vi["fw"]} (running app FW: {vi["fw_running"]}), mode byte {vi["mode"]}, '
                f'weights "{vi["weights"]}"')
            log(f'  serial "{s.rd(0x14500, 16).rstrip(bytes(1)).decode("latin-1")}"')
        finally:
            s.close()


def scaler_session_checks(a, mon, sc, img, info, want_write, ident):
    """Realtek read-only pre-flight. Returns (dict with layout info, all_ok)."""
    res = {}
    nb = len(img) // BANK if img else None
    hard = True
    model = ident['model']

    log('Step 1: monitor MCU identity')
    res['hw'] = ident['hw']
    hard &= ok(ident['hw'] == 2, f'HW version {ident["hw"]} (scaler-file layout with info block at 0xF800)',
               f'HW version {ident["hw"]} != 2: file layout assumptions do not hold')
    hard &= ok(model is not None and ident['family'] == 'realtek',
               f'{model} uses a Realtek scaler with FW "{ident["fw"]}"',
               f'model index 0x{ident["index"]:02X} is not a Realtek-scaler model in the registry')
    if info is not None:
        hard &= ok(info['model_index'] == ident['index'],
                   f'file model index 0x{info["model_index"]:02X} matches the monitor',
                   f'file model index 0x{info["model_index"]:02X} != monitor 0x{ident["index"]:02X}')
        for issue in fw_gate_issues(model, ident['fw'], info['version'], getattr(a, 'file', None)) \
                if model else []:
            hard &= ok(False, '', issue)
    res['monitor_id'] = mon.monitor_id()
    res['running_ver_uart'] = ident['fw']
    log(f'  monitor ID 0x{res["monitor_id"]:08X}, running scaler FW (UART) "{res["running_ver_uart"]}"')
    if not hard and want_write:
        return res, False

    log('Step 2: handshake with running scaler firmware, ask for the dual-image layout')
    sc.handshake()
    start, size, flag, r2, r4 = sc.layout()
    res.update(start=start, size=size, flag=flag)
    log(f'  CA 02 -> {r2.hex(" ")}: start bank 0x{start:02X} ({start}), FW size {size} banks')
    log(f'  CA 04 -> {r4.hex(" ")}: user-flag address 0x{flag:06X}')
    hard &= ok(size != 0, 'FW size reported', 'FW size 0 (unknown) - refusing')
    if nb is not None:
        hard &= ok(size >= nb, f'FW size {size} >= file banks {nb}',
                   f'FW size {size} < file banks {nb} (vendor tool error 0xD8D)')
    slots = scaler_slots(start, size)
    hard &= ok(slots is not None, 'start bank matches a 2 + N*size dual-image layout',
               f'start bank 0x{start:X} does not match the expected dual-image layout')
    hard &= ok(BANK <= flag < 2 * BANK, 'flag address lies in boot bank 1',
               'flag address outside boot bank 1 - layout not understood')

    log('Step 3: enter ISP mode (screen goes dark until the scaler is reset)')
    id0, id1, v77 = sc.enter_isp()
    stype = SCALER_IDS.get((id0, id1))
    log(f'  scaler ID regs 0x{id0:02X} 0x{id1:02X} -> type '
        + (f'0x{stype:02X}' if stype else 'unknown') + f'; XFR 77 = 0x{v77:02X}')
    res['stype'] = stype
    if stype not in RTK_WRITE_TYPES:
        ok(False, '', f'scaler type {f"0x{stype:02X}" if stype else "unknown"}: only type 0x47 '
                      f'(RTD2739 family, ID D4/12) is implemented; stopping after identification. '
                      f'Please report this ID.')
        return res, False
    ok(True, 'scaler type 0x47 (RTD2739 family)', '')
    hard &= ok(not v77 & 0x08, 'flash in 3-byte address mode', '4-byte address mode not supported')

    log('Step 4: SPI flash identification')
    jid, res_id = sc.jedec()
    cap = flash_capacity(jid)
    res.update(jedec=jid, capacity=cap)
    log(f'  JEDEC ID {jid.hex(" ")} ({MFR_NAMES.get(jid[0], "unknown vendor")}), RES/device ID 0x{res_id:02X}, '
        + (f'capacity {cap // 1024 // 1024} MiB = {cap // BANK} banks' if cap else 'capacity unknown'))
    hard &= ok(cap is not None and jid not in (b'\xff\xff\xff', b'\x00\x00\x00'),
               'flash answers with a valid JEDEC ID', 'no/invalid JEDEC ID')
    if cap and slots:
        end = max(slots) + size
        hard &= ok(end * BANK <= cap, f'dual-image layout (banks 0..0x{end - 1:X}) fits in the flash',
                   f'layout needs {end} banks but the flash has {cap // BANK}')
        if nb is not None:
            hard &= ok((start + nb) * BANK <= cap, f'start bank + {nb} <= {cap // BANK}',
                       f'start bank + {nb} exceeds the flash size')
    srs = sc.read_srs()
    res['srs'] = srs
    log(f'  status registers SR1 0x{srs[0]:02X}  SR2 0x{srs[1]:02X}  SR3 0x{srs[2]:02X}'
        f'  (BP bits 0x{srs[0] & 0x7C:02X}, CMP {srs[1] >> 6 & 1}, SRP0 {srs[0] >> 7})')
    protected = bool(srs[0] & 0x7C) or bool(srs[1] & 0x40)
    res['protected'] = protected
    if want_write and protected:
        hard &= ok(jid[0] in SR_KNOWN_MFR and not srs[2] & 0x04,
                   'flash is write-protected; status-register layout known, will unprotect and restore',
                   'flash is write-protected and its SR layout is unknown (or WPS set) - refusing')
    elif not protected:
        log('  flash block protection is off: no status-register writes needed')

    log('Step 5: read path self-test against the scaler HW CRC')
    v = sc.calibrate_read(0x0100)
    hard &= ok(v is not None, f'flash read matches HW CRC-8 (read framing variant {v})',
               'neither read framing matches the HW CRC - refusing')
    if v is None:
        return res, False
    if slots:
        tgt, run = slots
        rb = parse_scaler_info(sc.read_verified((run << 16) + SCALER_INFO_OFF, 0x200), ident['index'])
        tb = parse_scaler_info(sc.read_verified((tgt << 16) + SCALER_INFO_OFF, 0x200), ident['index'])
        res.update(running=rb, target=tb, running_start=run)
        log(f'  running slot @bank 0x{run:02X}: ' + fmt_info(rb))
        log(f'  target  slot @bank 0x{tgt:02X}: ' + fmt_info(tb))
        hard &= ok(rb['valid'], f'running slot holds a valid image for model index 0x{ident["index"]:02X} '
                                f'(layout confirmed by real data)',
                   'running slot does not contain the expected info block - layout not understood')
        if info is not None and rb['valid']:
            ok(info['chip'] == rb['chip'], f'file chip "{info["chip"]}" = running image chip',
               f'file chip "{info["chip"]}" differs from running image chip "{rb["chip"]}" (warning only)')
        if rb['valid']:
            ok(rb['version'] == res['running_ver_uart'],
               'running slot version matches the UART-reported version',
               f'UART says "{res["running_ver_uart"]}" but running slot says "{rb["version"]}" (warning only)')
        fl = sc.read_verified(flag & ~0xFFF, 0x1000)
        o = flag & 0xFFF
        res['flag_sector'] = fl
        log(f'  target flag @0x{flag:06X}: {fl[o:o + 5].hex(" ")}')
        for d in (-0x1000, 0x1000):
            alt = flag + d
            if BANK <= alt < 2 * BANK:
                log(f'  (for comparison) 0x{alt:06X}: {sc.read_verified(alt, 5).hex(" ")}')
    if img is not None:
        log(f'  new image: ' + fmt_info(info))
    return res, hard


def dump_flash(sc, cap, path):
    log(f'Dumping {cap // BANK} banks ({cap // 1024} KiB) to {path} with per-bank HW-CRC check')
    t0 = time.monotonic()
    tmp = path + '.part'
    with open(tmp, 'wb') as f:
        for b in range(cap // BANK):
            f.write(sc.read_verified(b << 16, BANK))
            el = time.monotonic() - t0
            eta = el / (b + 1) * (cap // BANK - b - 1)
            progress(f'  bank 0x{b:02X}/{cap // BANK - 1:02X}  {el:5.0f}s elapsed, ~{eta:4.0f}s left')
    progress_end()
    os.replace(tmp, path)
    data = _read(path, 'rb')
    log(f'  saved {len(data)} B, sha256 {sha256(data)} ({time.monotonic() - t0:.0f}s)')
    return data


def verify_backup(sc, cap, data, critical):
    """Compare a backup file with the flash (HW CRC per bank). Banks in `critical` must match;
    differences elsewhere (e.g. OSD settings / NVRAM banks) are only reported."""
    log('Verifying backup file against the flash (HW CRC per bank)')
    if len(data) != cap:
        raise ToolError(f'backup is {len(data)} B but the flash is {cap} B')
    diff = []
    for b in range(cap // BANK):
        progress(f'  bank 0x{b:02X}')
        if sc.hwcrc(b << 16, BANK) != crc8(data[b * BANK:(b + 1) * BANK]):
            diff.append(b)
    progress_end()
    bad = [b for b in diff if b in critical]
    if bad:
        raise ToolError('backup differs from flash in bank(s) ' + ', '.join(f'0x{b:02X}' for b in bad)
                        + ' - take a fresh backup')
    if diff:
        log('  [WARN] backup differs in non-critical bank(s) ' + ', '.join(f'0x{b:02X}' for b in diff)
            + ' (settings/NVRAM; not touched by the update)')
    log('  backup matches the flash in boot, running and target banks')


def finish_scaler(sc, mon):
    devnum = mon.node.devnum
    log('Resetting scaler (XFR EE bit1); the monitor USB side may re-enumerate')
    sc.reset()
    mon.close()
    time.sleep(3)
    m2 = wait_monitor(devnum)
    try:
        time.sleep(2)
        for _ in range(15):
            try:
                v = m2.fw_version().decode('latin-1')
                if v.strip('\x00'):
                    log(f'  scaler answers, FW version (UART) "{v}"')
                    return v
            except (OSError, TimeoutError):
                pass
            time.sleep(2)
        log('  [WARN] scaler did not report a FW version yet')
        return None
    finally:
        m2.close()


def confirm(a, text, word):
    if a.yes:
        return
    if not sys.stdin.isatty():
        raise ToolError('refusing to write without a terminal; pass --yes to confirm non-interactively')
    print(text)
    if input(f'Type {word} to continue: ').strip() != word:
        raise ToolError('aborted by user')


def identify_monitor(mon):
    """identify() + scaler family for the running FW; logs the result."""
    ident = mon.identify()
    md = ident['model']
    if md is None:
        raise ToolError(f'model index 0x{ident["index"]:02X} (ModelType {ident["type"]}) is not in '
                        f'{REGISTRY_FILE}; nothing is known about this monitor')
    fam, chip, link = md.scaler_family(ident['fw'])
    ident.update(family=fam, chip=chip, link=link)
    log(f'Monitor: {md}, scaler FW "{ident["fw"]}", HW version {ident["hw"]}, '
        f'scaler family {FAMILY_NAME.get(fam, fam)}' + (f' ({chip}, {link} link)' if fam == 'novatek' else ''))
    return ident


def cmd_scaler_probe(a):
    warn_ddc_users()
    mon = open_monitor(a.hidraw)
    try:
        ident = identify_monitor(mon)
    except BaseException:
        mon.close()
        raise
    if ident['family'] == 'novatek':
        return novatek_probe(a, mon, ident)
    if ident['family'] == 'mtk':
        return mtk_probe(a, mon, ident)
    if ident['family'] != 'realtek':
        mon.close()
        raise ToolError(f'{ident["model"].display}: the vendor app has no scaler update for this model '
                        f'(running FW "{ident["fw"]}")')
    img = info = None
    if a.file:
        try:
            img, info, _ = check_scaler_file(a.file, model=ident['model'])
        except BaseException:
            mon.close()
            raise
    sc = Scaler(mon)
    try:
        res, good = scaler_session_checks(a, mon, sc, img, info, want_write=False, ident=ident)
        if a.dump and res.get('capacity') and sc.read_variant is not None:
            dump_flash(sc, res['capacity'], a.dump)
    except BaseException:
        if sc.in_isp:
            log('error inside ISP session -> resetting scaler')
            finish_scaler(sc, mon)
        else:
            mon.close()
        raise
    if sc.in_isp:
        finish_scaler(sc, mon)
    else:
        mon.close()
    log('Result: ' + ('all checks passed' if good else 'SOME CHECKS FAILED - do not flash'))
    return 0 if good else 2


def cmd_scaler_flash(a):
    warn_ddc_users()
    mon = open_monitor(a.hidraw)
    try:
        ident = identify_monitor(mon)
        md = ident['model']
        if ident['family'] in ('novatek', 'mtk'):
            raise ToolError(f'{md.display} has a {FAMILY_NAME[ident["family"]]} scaler. Its update protocol '
                            f'is decoded but has never been tested, so this tool has no write path for it. '
                            f'Run `scaler-probe` and share the log to help get it there.')
        if ident['family'] != 'realtek':
            raise ToolError(f'{md.display}: the vendor app has no scaler update for this model '
                            f'(running FW "{ident["fw"]}")')
        img, info, _ = check_scaler_file(a.file, model=md)
    except BaseException:
        mon.close()
        raise
    nb = len(img) // BANK
    sc = Scaler(mon)
    written_any = False
    try:
        res, good = scaler_session_checks(a, mon, sc, img, info, want_write=True, ident=ident)
        if not good:
            raise ToolError('pre-flight checks failed; nothing was written')
        cap, start, flag = res['capacity'], res['start'], res['flag']
        if os.path.exists(a.backup):
            run = res['running_start']
            critical = set(range(0, 2)) | set(range(run, run + res['size'])) | set(range(start, start + nb))
            verify_backup(sc, cap, _read(a.backup, 'rb'), critical)
        else:
            dump_flash(sc, cap, a.backup)
        log()
        log('Summary')
        log(f'  write {nb} banks of {a.file} to flash banks 0x{start:02X}..0x{start + nb - 1:02X}')
        log(f'  running image (banks 0x{res["running_start"]:02X}.., "{res["running"]["version"]}") is not touched')
        log(f'  new image "{info["version"]}", flag AA FF AA at 0x{flag:06X} written only after all banks verify')
        log(f'  backup: {a.backup}')
        if a.dry_run:
            log('DRY RUN: all checks done, nothing written. Resetting scaler.')
            finish_scaler(sc, mon)
            return 0
        confirm(a, 'Keep the monitor powered and the PC awake. The screen stays dark during the update.',
                'FLASH')

        signal.signal(signal.SIGINT, signal.SIG_IGN)       # no Ctrl-C half-way through a bank
        log('(Ctrl-C is ignored from now on)')
        t0 = time.monotonic()
        srs = res['srs']
        if res['protected']:
            log('Unprotecting flash')
            sc.wp_pin_high()
            sc.write_sr(0x01, 0x00)              # as the vendor tool (Flash.dat unprotect value)
            if srs[1] & 0x40:
                sc.write_sr(0x31, srs[1] & ~0x40 & 0xFF)
            now = sc.read_srs()
            log(f'  SR now {now[0]:02X} {now[1]:02X} {now[2]:02X}')
            if now[0] & 0x7C or now[1] & 0x40:
                raise ToolError('flash is still protected after SR write - nothing else was written')
            written_any = True
        else:
            sc.wp_pin_high()

        # clear the target image's flag (vendor EraseFlagType 3)
        o = flag & 0xFFF
        sec = flag & ~0xFFF
        cur = sc.read_verified(sec, 0x1000)
        if cur[o:o + 5] != b'\xff' * 5:
            buf = bytearray(cur)
            buf[o:o + 5] = b'\xff' * 5
            log(f'Clearing old flag at 0x{flag:06X} ({cur[o:o + 5].hex(" ")}): sector 0x{sec:06X} erase + rewrite')
            written_any = True
            sc.erase4k(sec)
            for attempt in range(10):          # critical window: never give up early
                try:
                    sc.program(sec, bytes(buf))
                    break
                except (OSError, TimeoutError, ToolError) as e:
                    log(f'  rewrite attempt {attempt + 1} failed: {e}')
                    time.sleep(0.5)
                    try:
                        sc.erase4k(sec)
                    except Exception as e2:
                        log(f'  re-erase failed: {e2}')
            else:
                with open(a.backup + f'.sector_{sec:06X}.bin', 'wb') as f:
                    f.write(buf)
                raise ToolError(f'COULD NOT REWRITE FLAG SECTOR 0x{sec:06X}. Do not power off. '
                                f'Its intended content is saved next to the backup.')
        else:
            log(f'Old flag at 0x{flag:06X} already blank')

        written_any = True
        total = nb
        for n_done, i in enumerate(reversed(range(nb))):
            bank = start + i
            blk = img[i * BANK:(i + 1) * BANK]
            L = len(blk.rstrip(b'\xff'))
            for attempt in range(3):
                try:
                    def cb(x, bank=bank, L=L, n_done=n_done):
                        el = time.monotonic() - t0
                        progress(f'  bank 0x{bank:02X} ({n_done + 1}/{total}) {x * 100 // max(L, 1):3d}%  '
                                 f'{el:5.0f}s elapsed')
                    progress(f'  bank 0x{bank:02X} ({n_done + 1}/{total}) erase')
                    sc.erase64k(bank)
                    if L:
                        sc.program(bank << 16, blk[:L], cb)
                    if sc.hwcrc(bank << 16, BANK) != crc8(blk):
                        raise ToolError(f'bank 0x{bank:02X} full-bank verify failed')
                    break
                except (OSError, TimeoutError, ToolError) as e:
                    progress_end()
                    log(f'  bank 0x{bank:02X} attempt {attempt + 1} failed: {e}')
                    if attempt == 2:
                        raise
        progress_end()

        log('Final verify of all written banks (HW CRC)')
        for i in range(nb):
            if sc.hwcrc((start + i) << 16, BANK) != crc8(img[i * BANK:(i + 1) * BANK]):
                raise ToolError(f'final verify failed at bank 0x{start + i:02X}; flag NOT written')
        log('  all banks verified')

        log(f'Writing user flag AA FF AA at 0x{flag:06X}')
        sc.program(flag, b'\xAA\xFF\xAA')
        log(f'  flag reads back {sc.read_verified(flag, 5).hex(" ")}')

        if res['protected']:
            log(f'Restoring status registers SR1 0x{srs[0]:02X} SR2 0x{srs[1]:02X}')
            sc.write_sr(0x01, srs[0])
            if srs[1] & 0x40:
                sc.write_sr(0x31, srs[1])
            now = sc.read_srs()
            log(f'  SR now {now[0]:02X} {now[1]:02X} {now[2]:02X}')
            if (now[0] & 0xFC) != (srs[0] & 0xFC) or (now[1] & 0x40) != (srs[1] & 0x40):
                log('  [WARN] status registers not fully restored (flash content is fine)')
        log(f'Flash done in {time.monotonic() - t0:.0f}s')
    except BaseException as e:
        log(f'ERROR: {e}')
        if written_any:
            log('Flash was modified but the new image flag was NOT written: the previously running '
                'image is still the flagged one. A reset / power cycle should boot it. Re-run the flash.')
        if sc.in_isp:
            finish_scaler(sc, mon)
        else:
            mon.close()
        raise
    v = finish_scaler(sc, mon)
    if v == info['version']:
        log(f'SUCCESS: scaler now runs "{v}"')
        log('NOTE: on the X36 the new firmware boot-looped (USB hub reset every ~6.5 s, black screen,')
        log('      orange LED) after the soft reset until the monitor was cold power-cycled. If this')
        log('      monitor does the same: switch it off, unplug mains for ~30 s, plug back in, switch on.')
    else:
        log(f'Scaler reports "{v}", expected "{info["version"]}". Power-cycle the monitor and run '
            f'`info`; the boot code may need a cold start to switch images.')
    return 0


def sensor_checks(s, img):
    hard = True
    log('Step 1: sensor identity')
    chip = int.from_bytes(s.rd(0x2003C, 2), 'little')
    hard &= ok(chip == 0x0620, 'chip ID 0x0620 (EV620; matches file layout)', f'chip ID 0x{chip:04X} is not EV620')
    vi = s.version_info()
    log(f'  firmware {vi["fw"]} (app FW running: {vi["fw_running"]}), mode byte {vi["mode"]}, '
        f'weights "{vi["weights"]}"')
    sn = s.rd(0x14500, 16)
    log(f'  scaler serial stored in sensor: {sn.hex(" ")} "{sn.rstrip(bytes(1)).decode("latin-1")}"')
    return hard, vi, sn


def sensor_flash_reads(s, ranges, cb_label=''):
    was = s.timer1(False)
    try:
        out = []
        for a, n in ranges:
            out.append(s.flash_read(a, n, (lambda i, a=a, n=n: progress(
                f'  {cb_label} 0x{a + i:05X} {i * 100 // n:3d}%')) if n > 0x1000 else None))
        if any(n > 0x1000 for _, n in ranges):
            progress_end()
        return out
    finally:
        if was:
            s.timer1(True)


def monitor_model_for_sensor(a):
    """Model of the attached monitor, for the sensor file-name rule; None if it cannot be asked."""
    try:
        m = open_monitor(a.hidraw)
    except ToolError as e:
        log(f'  [WARN] cannot ask the monitor for its model ({e}); using the file name instead')
        return None
    try:
        ident = m.identify()
    except (OSError, TimeoutError, ToolError) as e:
        log(f'  [WARN] model query failed ({e}); using the file name instead')
        return None
    finally:
        m.close()
    md = ident['model']
    log(f'Monitor: {md if md else "unknown model index 0x%02X" % ident["index"]}')
    if md is not None and not md.sensor:
        raise ToolError(f'the vendor app has no AI Care sensor update for {md.display}')
    return md


def cmd_sensor_probe(a):
    md = monitor_model_for_sensor(a) if find_monitor_nodes() else None
    img = check_sensor_file(a.file, model=md) if a.file else None
    wait_for_sensor(a.wait)
    mons = find_monitor_nodes()
    s = open_sensor(mons[0].parent_port if mons else None, a.sensor_hidraw)
    try:
        good, vi, sn = sensor_checks(s, img)
        log('Step 2: flash reads (Timer1 paused as the SDK does)')
        hdr, model = sensor_flash_reads(s, [(0xFD0, 0x30), (0x6000, 16)])
        log(f'  flash 0xFD0 version block: {hdr[:13].hex(" ")} -> {hdr[0]}.{hdr[1]}.{hdr[2]} '
            f'"{hdr[5:13].decode("latin-1")}"')
        log(f'  flash 0x6000 model name: "{model.rstrip(bytes([0xFF, 0])).decode("latin-1")}"')
        good &= ok(hdr[0:3] == bytes(vi['raw'][3:6]) or not vi['fw_running'],
                   'flash version block matches the running FW version',
                   'flash version block differs from running FW version (info only)') or True
        if img is not None:
            log(f'  file version {sensor_file_version(img)}, flash header '
                + ('identical to file' if hdr[0x10:0x30] == img[0xFE0:0x1000] else 'differs from file'))
        if a.dump:
            data = sensor_dump(s, a.dump)
            ok(data[:2] == b'MT', 'dump starts with "MT"', 'dump does not start with "MT"')
    finally:
        s.close()
    log('Result: ' + ('all checks passed' if good else 'SOME CHECKS FAILED - do not flash'))
    return 0 if good else 2


def sensor_dump(s, path, size=0x40000):
    log(f'Dumping sensor flash 0x0..0x{size:X} to {path} (read twice and compared)')
    a1, = sensor_flash_reads(s, [(0, size)], 'pass 1')
    a2, = sensor_flash_reads(s, [(0, size)], 'pass 2')
    if a1 != a2:
        bad = next(i for i in range(size) if a1[i] != a2[i])
        raise ToolError(f'sensor flash reads are not stable (first difference at 0x{bad:X})')
    with open(path + '.part', 'wb') as f:
        f.write(a1)
    os.replace(path + '.part', path)
    log(f'  saved {len(a1)} B, sha256 {sha256(a1)}')
    return a1


def cmd_sensor_flash(a):
    md = monitor_model_for_sensor(a) if find_monitor_nodes() else None
    img = check_sensor_file(a.file, model=md)
    wait_for_sensor(a.wait)
    mons = find_monitor_nodes()
    parent = mons[0].parent_port if mons else None
    s = open_sensor(parent, a.sensor_hidraw)
    regions = [(0x0000, 0x5000), (0x8000, 0x18000)]
    try:
        good, vi, sn = sensor_checks(s, img)
        if not good:
            raise ToolError('pre-flight checks failed; nothing was written')
        if os.path.exists(a.backup):
            bk = _read(a.backup, 'rb')
            log(f'Verifying backup {a.backup} against flash (bank 0 regions + model area)')
            cur = sensor_flash_reads(s, [(0, 0x20000)], 'verify')[0]
            if len(bk) < 0x20000 or any(bk[a:a + n] != cur[a:a + n] for a, n in regions):
                raise ToolError('backup differs from current sensor flash in the regions to be written '
                                '- take a fresh backup')
            if bk[0x5000:0x8000] != cur[0x5000:0x8000]:
                log('  [INFO] 0x5000-0x7FFF (kept, not written) changed since the backup')
            log('  backup matches the flash in the regions to be written')
        else:
            sensor_dump(s, a.backup)
        log()
        log('Summary')
        log(f'  current firmware {vi["fw"]}, new file version {sensor_file_version(img)}')
        log('  erase+write flash 0x00000-0x04FFF and 0x08000-0x1FFFF from the file; 0x05000-0x07FFF kept')
        if a.dry_run:
            log('DRY RUN: all checks done, nothing written.')
            return 0
        confirm(a, 'The sensor is not needed for the picture. Keep USB connected during the update.', 'FLASH')

        signal.signal(signal.SIGINT, signal.SIG_IGN)
        node = s.node
        s.timer1(False)
        if vi['mode'] != 3 and vi['fw_running']:
            log('Switching sensor to ROM code: erase sector 0, reset')
            s.special(0x16, 0x00)
            s.erase(0x0, 1)
            s.reset()
            s.close()
            s = wait_sensor_reenum(node)
            node = s.node
            log(f'  sensor back as {node}')
        elif vi['mode'] == 3:
            log('Mode byte is 3: SDK skips the ROM-code switch and writes with the app firmware running')
        else:
            log('Sensor already in ROM-code mode (no app firmware running)')

        for attempt in range(4):
            try:
                s.special(0x15, 0x01)
                s.special(0x16, 0x00)
                for start, ln in regions:
                    if attempt < 2:
                        log(f'  erase 0x{start:05X} ({ln >> 12} sectors)')
                        s.erase(start, ln >> 12)
                        s.program(start, img[start:start + ln],
                                  lambda i, start=start, ln=ln: progress(f'  write 0x{start + i:05X} {i * 100 // ln:3d}%'))
                        progress_end()
                    else:                                     # SDK fallback: per-sector
                        for sa in range(start, start + ln, 0x1000):
                            s.erase(sa, 1)
                            s.program(sa, img[sa:sa + 0x1000])
                            progress(f'  sector 0x{sa:05X}')
                        progress_end()
                log('  read-back verify of both regions')
                back = sensor_flash_reads(s, regions, 'verify')
                bad = [r for r, d in zip(regions, back) if d != img[r[0]:r[0] + r[1]]]
                if bad:
                    raise ToolError(f'read-back mismatch in {[(hex(x), hex(y)) for x, y in bad]}')
                log('  read-back OK')
                break
            except (OSError, TimeoutError, ToolError) as e:
                progress_end()
                log(f'  attempt {attempt + 1} failed: {e}')
                if attempt == 3:
                    raise ToolError('sensor update failed; the sensor stays in ROM code. Re-run sensor-flash.')
                time.sleep(0.1)

        log('Resetting sensor into the new firmware')
        s.reset()
        s.close()
        s = wait_sensor_reenum(node)
        s.timer1(True)
        log('Post-update checks')
        chip = int.from_bytes(s.rd(0x2003C, 2), 'little')
        vi2 = s.version_info()
        good = ok(chip != 0, f'IC version 0x{chip:04X}', 'IC version 0')
        good &= ok(bool(vi2['weights']), f'weight version "{vi2["weights"]}"', 'weight version empty')
        good &= ok(vi2['fw'] != '0.0.0.0000', f'firmware {vi2["fw"]}', 'firmware version 0.0.0.0000')
        was = s.timer1(False)
        calc = s.rd(0x14142, 2)
        fl = s.flash_read(0x90E8, 2)[::-1]
        gold = s.rd(0x14140, 2)
        if was:
            s.timer1(True)
        good &= ok(calc == fl == gold, f'weight golden CRC {gold.hex()}',
                   f'weight CRC mismatch calc {calc.hex()} flash {fl.hex()} golden {gold.hex()}')
        s.wr(0x14500, sn)
        log('  serial number restored')
        log('SUCCESS' if good else 'Update written, but post-checks failed (see above)')
        return 0 if good else 2
    finally:
        s.close()


# --------------------------------------------------------------------------------------------
# Novatek scaler (MSIISPDll.dll; NT684xx "400 series" and NT685xx): probe only
# Source: reverse engineering of MSIISPDll.dll (MSI Gaming Intelligence)
# --------------------------------------------------------------------------------------------
class NovatekIsp:
    """ISP frames to the Novatek scaler, tunnelled by the MCU in report 0x02 (UART link) or 0x04
    (I2C link). Payload: P[0] = MCU opcode, P[1] = I2C read address (I2C link only), P[2] = 0,
    P[3..] = scaler frame. The scaler's answer is at R[3..] and ends with an XOR byte."""
    ON = b'#nvtISP_MODE_ON#'
    OFF = b'#nvtISP_MODE_OFF#'

    def __init__(self, mon, link):
        self.m = mon
        self.i2c = link == 'I2C'
        self.rid = 0x04 if self.i2c else 0x02
        self.in_isp = False

    def xfer(self, op, frame, rd=0x6F, want=0, delay_ms=0):
        P = bytes([op, rd if self.i2c else 0, 0]) + bytes(frame)
        r = self.m.raw_xfer(self.rid, P, delay_ms / 1000, reply=bool(want))
        if not want:
            return None
        R = r[1:]
        log(f'  reply (input report 0x{r[0]:02X}): {bytes(R[:12]).hex(" ")}')
        if self.i2c and R[1] == 0:
            raise ToolError(f'ISP {op:02X}: no I2C acknowledge from the scaler')
        F = R[3:3 + want]
        if len(F) < want or xor8(F[:-1]) != F[-1]:
            raise ToolError(f'ISP {op:02X}: reply fails the XOR check')
        return F

    def enter(self):
        """A0: enter ISP. Returns the 16-bit chip ID."""
        f = self.ON + bytes([xor8(self.ON)]) if not self.i2c else bytes([0x04, 0x34, 0x06, 0x36])
        self.in_isp = True
        F = self.xfer(0xA0, f, want=5)
        return (F[2] << 8) | F[3]

    def exit(self):
        """A1: leave ISP; the scaler restarts (no reply)."""
        f = self.OFF + bytes([xor8(self.OFF)]) if not self.i2c else bytes([0x04, 0x34, 0x06, 0x3C])
        self.xfer(0xA1, f, rd=0)
        self.in_isp = False


def _save(path, data):
    if os.path.dirname(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)
    _give_to_sudo_user(path)


def nvt_read_backups(mon, md, legacy, prefix):
    """Read (MCU GET commands only) what the vendor app saves before a Novatek update:
    400 series: per-port EDIDs; NT685xx: colour calibration + serial number."""
    good = True
    mon.uart('5800140\r')                                  # vendor "prepare" request
    if legacy:
        for port in md.edid_ports:
            i, data = EDID_PORTS[port], bytearray()
            try:
                for off in range(0, 256, 32):
                    P = bytes(mon.cmd01(b'580Z' + bytes([0x30 + i, off >> 8, off & 0xFF, 0x0D]), 0x00))
                    if P[:5] != b'5b00Z':
                        raise ToolError(f'unexpected reply {P[:8].hex(" ")}')
                    data += P[5:37]
            except (OSError, TimeoutError, ToolError) as e:
                good &= ok(False, '', f'EDID {port}: read failed ({e})')
                continue
            sums = [sum(data[k:k + 128]) & 0xFF for k in (0, 128)]
            ok(sums[0] == 0, f'EDID {port}: 256 B read, block checksums {sums}',
               f'EDID {port}: block 0 checksum is not 0 ({sums}) - saved anyway')
            _save(f'{prefix}_{port}_EDID.bin', bytes(data))
        return good
    for name, req, hdr, n in (('ColorTemp', b'580[000\r', b'5b00[', 12), ('SN', b'5800131\r', b'5b00131', 13)):
        try:
            P = bytes(mon.cmd01(req, 0x00))
        except (OSError, TimeoutError) as e:
            good &= ok(False, '', f'{name}: no reply ({e})')
            continue
        d = P[len(hdr):len(hdr) + n]
        valid = P[:len(hdr)] == hdr and P[len(hdr) + n] == (sum(d) & 0xFF)
        good &= ok(valid, f'{name}: {n} B, checksum OK', f'{name}: unexpected reply {P[:24].hex(" ")}')
        _save(f'{prefix}_{name}_reply.bin', P)
    return good


def _wait_restart(seconds, label):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        progress(f'  waiting for the {label} to restart: {end - time.monotonic():3.0f}s')
        time.sleep(1)
    progress_end()


def nvt_after_isp(devnum, link):
    """After A1: wait as the vendor DLL does, restore the UART link, wait for the scaler."""
    _wait_restart(30, 'scaler')
    m2 = wait_monitor(devnum)
    try:
        if link == 'I2C':
            m2.set_interface(0)
            log('  scaler link set back to UART')
        for _ in range(10):
            try:
                P = bytes(m2.uart('5800100\r'))
                if P[:5] == b'5b001' and P[8:9] == b'1':
                    log(f'  scaler ready, FW "{m2.fw_version().decode("latin-1")}"')
                    return True
            except (OSError, TimeoutError):
                pass
            time.sleep(1)
        log('  [WARN] the scaler does not report ready; power-cycle the monitor')
        return False
    finally:
        m2.close()


def novatek_probe(a, mon, ident):
    md, link = ident['model'], ident['link']
    legacy = ident['chip'] == 'Nuvoton'
    devnum = mon.node.devnum
    nvt = None
    good = True
    try:
        log(f'Step 1: transport ({"NT684xx 400 series" if legacy else "NT685xx"}, {link} link)')
        rid = 0x04 if link == 'I2C' else 0x02
        good &= ok(('out', rid) in mon.node.report_sizes,
                   f'HID descriptor has output report 0x{rid:02X}',
                   f'HID descriptor has no output report 0x{rid:02X}: no {link} ISP path on this MCU')
        if a.file:
            _, info, _ = check_novatek_file(a.file, model=md, panel=ident['panel'])
            for issue in fw_gate_issues(md, ident['fw'], None, a.file):
                good &= ok(False, '', issue)
        if not good:
            mon.close()
            return 2
        log('Step 2: read-only backup of what the vendor app restores after an update')
        if link == 'I2C':
            mon.set_interface(0)                           # vendor: backups run over UART
            time.sleep(0.1)
        prefix = a.backup_prefix or os.path.join(
            'backups', f'{md.name}_{time.strftime("%Y%m%d_%H%M%S")}')
        good &= nvt_read_backups(mon, md, legacy, prefix)
        log(f'  saved under {prefix}_*')
        if a.no_isp:
            mon.close()
            log('Result: --no-isp given, ISP not entered')
            return 0 if good else 2
        log('Step 3: ISP identification (enter ISP, read chip ID, leave ISP)')
        confirm(a, 'This sends Novatek ISP commands that have never been tested on real hardware. Nothing '
                   'is erased or written, but the screen goes dark and the scaler restarts (~30 s). If it '
                   'stays dark, power-cycle the monitor.', 'PROBE')
        nvt = NovatekIsp(mon, link)
        if link == 'I2C':
            mon.raw_xfer(0x01, b'580040:\r', reply=False)  # vendor _EnableISP, meaning unknown
            time.sleep(0.2)
            mon.set_interface(1)
        elif not legacy:
            mon.set_interface(0)
        time.sleep(2)
        try:
            chip = nvt.enter()
            name = NVT_A500.get(chip) or NVT_LEGACY.get(chip)
            good &= ok(name is not None, f'chip ID 0x{chip:04X} = {name}',
                       f'chip ID 0x{chip:04X} is unknown to the vendor DLL')
            if name:
                fam_ok = (chip in NVT_LEGACY) == legacy
                ok(fam_ok, 'chip family matches the model table',
                   f'chip family differs from what the model table suggests ({ident["chip"]}) - please report')
        except (OSError, TimeoutError, ToolError) as e:
            good &= ok(False, '', f'enter ISP failed: {e}')
        log('Leaving ISP (A1); the scaler restarts')
    except BaseException as e:
        if nvt is None:
            mon.close()
            raise
        good = False
        log(f'error during the ISP probe ({e!r}) -> leaving ISP')
    if nvt is None:
        mon.close()
        return 0 if good else 2
    try:
        nvt.exit()
    except (OSError, TimeoutError) as e:
        log(f'  [WARN] A1 failed: {e}')
    mon.close()
    nvt_after_isp(devnum, link)
    log('Result: ' + ('all checks passed' if good else 'SOME CHECKS FAILED'))
    log('Please share this log: it is the first hardware evidence for this protocol on this model.')
    return 0 if good else 2


# --------------------------------------------------------------------------------------------
# MediaTek / MStar scaler (MSIISPDll_MTK.dll): probe + flash dump only
# Source: reverse engineering of MSIISPDll_MTK.dll (MSI Gaming Intelligence)
# --------------------------------------------------------------------------------------------
class MStarIsp:
    def __init__(self, mon):
        self.m = mon
        self.in_isp = False

    def speed(self, khz=400):
        """Bridge bus speed (MTK DLL only). True if the MCU acknowledges as the DLL expects."""
        r = self.m.raw_xfer(0x05, bytes([0x5A, 0xA5, 0xA0, khz & 0xFF, khz >> 8]))
        return bytes(r[:4]) == b'\x05\x5A\xA5\x5A', r

    def w(self, slave, data):
        self.m.i2c_write(slave, data[0], data[1:])

    def dbg_w16(self, addr, v):
        self.w(MTK_DBG, bytes([0x10, addr >> 8, addr & 0xFF, v]))

    def enter(self):
        self.in_isp = True
        self.w(MTK_ISP, b'MSTAR')
        self.w(MTK_DBG, b'SERDB')
        self.dbg_w16(0xC0C1, 0x53)
        self.dbg_w16(0x1FC1, 0x53)

    def exit(self):
        steps = (('C0C1=FF', lambda: self.dbg_w16(0xC0C1, 0xFF)), ('1FC1=FF', lambda: self.dbg_w16(0x1FC1, 0xFF)),
                 ('leave serial debug', lambda: self.w(MTK_DBG, b'\x45')),
                 ('leave ISP', lambda: self.w(MTK_ISP, b'\x24')))
        for label, fn in steps:
            try:
                fn()
            except (OSError, TimeoutError, I2CError) as e:
                log(f'  [WARN] exit step "{label}": {e}')
        self.in_isp = False

    def spi(self, cmd, nread=0):
        self.w(MTK_ISP, b'\x10' + bytes(cmd))
        d = b''
        if nread:
            self.w(MTK_ISP, b'\x11')
            d = self.m.i2c_read_raw(MTK_ISP, nread)
        self.w(MTK_ISP, b'\x12')
        return d

    def read(self, addr, n, cb=None):
        out = bytearray()
        while len(out) < n:
            a, k = addr + len(out), min(256, n - len(out))
            out += self.spi(bytes([0x03, (a >> 16) & 0xFF, (a >> 8) & 0xFF, a & 0xFF]), k)
            if cb and not (len(out) & 0xFFFF):
                cb(len(out))
        return bytes(out)


def mtk_probe(a, mon, ident):
    md = ident['model']
    devnum = mon.node.devnum
    isp = None
    good = True
    try:
        log('Step 1: transport')
        good &= ok(('out', 0x05) in mon.node.report_sizes, 'HID descriptor has the I2C bridge (report 0x05)',
                   'HID descriptor has no report 0x05: no I2C bridge on this MCU')
        img = None
        if a.file:
            img, _, _ = check_mtk_file(a.file, model=md)
        if not good:
            mon.close()
            return 2
        confirm(a, 'This sends MStar ISP commands that have never been tested on an MSI monitor. Nothing is '
                   'erased or written, but the screen goes dark and the scaler restarts (~25 s). If it '
                   'stays dark, power-cycle the monitor.', 'PROBE')
        log('Step 2: enter ISP and identify the SPI flash')
        isp = MStarIsp(mon)
        sp_ok, r = isp.speed(400)
        ok(sp_ok, 'bridge accepted the 400 kHz speed command',
           f'bus-speed reply {bytes(r[:8]).hex(" ")} is not 05 5A A5 5A (continuing)')
        isp.enter()
        jid = isp.spi(b'\x9F', 3)
        cap = flash_capacity(jid)
        log(f'  JEDEC ID {jid.hex(" ")} ({MFR_NAMES.get(jid[0], "unknown vendor")}), '
            + (f'{cap // 1048576} MiB' if cap else 'capacity unknown'))
        good &= ok(cap is not None and jid not in (b'\xff\xff\xff', b'\x00\x00\x00'),
                   'flash answers with a valid JEDEC ID', 'no/invalid JEDEC ID')
        if not good:
            raise ToolError('flash identification failed')
        sr1 = isp.spi(bytes([0x05]), 1)[0]
        log(f'  SR1 0x{sr1:02X}')
        log('Step 3: read the image metadata from the flash')
        meta = mtk_meta(isp.read(MTK_VER_OFF, MTK_IDX_OFF + 0x20 - MTK_VER_OFF), MTK_VER_OFF)
        log(f'  flash: version "{meta["version"]}", panel "{meta["panel"]}", model index 0x{meta["index"]:02X}')
        good &= ok(meta['index'] == ident['index'], 'model index in flash matches the monitor '
                   '(read path and file layout confirmed)',
                   f'model index in flash 0x{meta["index"]:02X} != monitor 0x{ident["index"]:02X}')
        if img is not None:
            head = isp.read(0, 0x10000)
            log('  first 64 KiB of the flash ' + ('are identical to the file' if head == img[:0x10000]
                                                  else 'differ from the file'))
        if a.dump and cap:
            t0 = time.monotonic()
            log(f'Dumping {cap // 1048576} MiB to {a.dump}')
            data = isp.read(0, cap, lambda n: progress(f'  0x{n:06X} {n * 100 // cap:3d}%  '
                                                       f'{time.monotonic() - t0:5.0f}s'))
            progress_end()
            bad = [o for o in random.sample(range(0, cap, 256), 32) if isp.read(o, 256) != data[o:o + 256]]
            good &= ok(not bad, 'dump spot check: 32 random pages read again and match',
                       f'reads are not stable (pages {[hex(o) for o in bad[:4]]}); dump not trusted')
            _save(a.dump + '.part', data)
            os.replace(a.dump + '.part', a.dump)
            log(f'  saved {len(data)} B, sha256 {sha256(data)} ({time.monotonic() - t0:.0f}s)')
    except (OSError, TimeoutError, ToolError) as e:
        if isp is None:                                    # before ISP: file check / user abort
            mon.close()
            raise
        good &= ok(False, '', str(e))
    except BaseException:
        if isp is not None and isp.in_isp:
            isp.exit()
        mon.close()
        raise
    if isp is not None and isp.in_isp:
        log('Leaving ISP; the scaler restarts')
        isp.exit()
    mon.close()
    if isp is not None:
        _wait_restart(25, 'scaler')
        m2 = wait_monitor(devnum)
        try:
            log(f'  scaler FW now "{m2.fw_version().decode("latin-1")}"')
        except (OSError, TimeoutError):
            log('  [WARN] scaler does not answer yet; power-cycle the monitor if the screen stays dark')
        finally:
            m2.close()
    log('Result: ' + ('all checks passed' if good else 'SOME CHECKS FAILED'))
    log('Please share this log: it is the first hardware evidence for this protocol on this model.')
    return 0 if good else 2


DEFAULT_RESET_FAMILY = None          # family to assume when a stuck scaler cannot be identified


def cmd_scaler_reset(a):
    mon = open_monitor(a.hidraw)
    fam, link = a.family, None
    if fam is None:
        try:
            ident = identify_monitor(mon)
            fam, link = ident['family'], ident['link']
        except (OSError, TimeoutError, ToolError) as e:
            fam = DEFAULT_RESET_FAMILY
            if fam is None:
                mon.close()
                raise ToolError(f'cannot identify the monitor ({e}); a stuck scaler does not answer. '
                                f'Pass --family realtek | novatek-uart | novatek-i2c | mtk')
    elif fam.startswith('novatek'):
        fam, link = 'novatek', fam.split('-')[1].upper()
    devnum = mon.node.devnum
    if fam == 'novatek':
        log(f'Sending Novatek ISP exit (A1, {link} link)')
        NovatekIsp(mon, link).exit()
        mon.close()
        nvt_after_isp(devnum, link)
        return 0
    if fam == 'mtk':
        log('Sending the MStar ISP exit sequence')
        MStarIsp(mon).exit()
        mon.close()
        return 0
    if fam != 'realtek':
        mon.close()
        raise ToolError('this model has no scaler update; nothing to reset')
    sc = Scaler(mon)
    log('Entering ISP (if needed) and resetting the scaler')
    try:
        if not (sc.rx(0x6F) & 0x80):
            sc.enter_isp()
        sc.in_isp = True
    except (I2CError, TimeoutError):
        sc.handshake()
        sc.enter_isp()
    finish_scaler(sc, mon)
    return 0


# --------------------------------------------------------------------------------------------
# --------------------------------------------------------------------------------------------
# OSD settings: read-only LongCMD dump and decode
# Source: reverse engineering of the X36 page of MSI Gaming Intelligence.
# (X36 index map from MPG341CQR_QD_OLED_X36.cs). Value lists marked '?' are inferred.
# --------------------------------------------------------------------------------------------
_OFFON = {0: 'Off', 1: 'On'}
_INPUTS = {0: 'HDMI1', 1: 'HDMI2', 2: 'DisplayPort', 3: 'Type-C'}
_LOC = {0: 'left-top', 1: 'right-top', 2: 'left-bottom', 3: 'right-bottom', 4: 'Customize'}
_LEVEL = {0: 'Off', 1: 'Level 1', 2: 'Level 2', 3: 'Level 3', 4: 'Level 4', 5: 'Level 5'}
_NAVI = {0: 'Off', 1: 'Brightness', 2: 'Mode', 3: 'Input Source', 4: 'AI Crosshair', 5: 'AI Vision',
         6: 'Timer', 7: 'Refresh Rate', 8: 'PIP/PBP', 9: 'Optix Scope', 10: 'Info On Screen',
         11: 'Audio Volume', '?': True}

# (index, width, group, label, options)  width 1 = one byte 0x30+v; 3/4 = ASCII decimal digits
X36_SETTINGS = [
    (71, 1, 'Mode', 'Mode', {0: 'Eco', 1: 'User', 2: 'Premium Color', 3: 'FPS', 4: 'Racing', 5: 'RTS',
                             6: 'RPG', 7: 'Black-White', 8: 'sRGB', 9: 'Adobe RGB', 10: 'Display P3'}),
    (6, 1, 'AI Navigator', 'Smart Crosshair', _OFFON),
    (7, 1, 'AI Navigator', 'Crosshair style (icon 1-8)', None),
    (8, 1, 'AI Navigator', 'Crosshair colour', {0: 'Adaptive', 1: 'Customize'}),
    (152, 3, 'AI Navigator', 'Crosshair custom R', None),
    (155, 3, 'AI Navigator', 'Crosshair custom G', None),
    (158, 3, 'AI Navigator', 'Crosshair custom B', None),
    (12, 1, 'AI Navigator', 'Crosshair icon size', {0: 'x0.5', 1: 'x1.0', 2: 'x1.5'}),
    (13, 4, 'AI Navigator', 'Crosshair position X (px)', None),
    (17, 4, 'AI Navigator', 'Crosshair position Y (px)', None),
    (22, 1, 'AI Navigator', 'AI Care Sensor', _OFFON),
    (23, 1, 'AI Navigator', 'AI Care Sensor Active Mode', {0: 'System Mode', 1: 'Monitor Mode'}),
    (24, 1, 'AI Navigator', 'Wake on Approach', _OFFON),
    (25, 1, 'AI Navigator', 'Wake on Approach timer (0-30, unit ?)', None),
    (26, 1, 'AI Navigator', 'Lock on Leave', _OFFON),
    (27, 1, 'AI Navigator', 'Lock on Leave timer (10-120, unit ?)', None),
    (28, 1, 'AI Navigator', 'Adaptive Dim', _OFFON),
    (29, 1, 'AI Navigator', 'AI Brightness', {0: 'Off', 1: 'Auto', 2: 'Customize'}),
    (30, 1, 'AI Navigator', 'AI Brightness custom level', None),
    (31, 1, 'AI Navigator', 'AI Light Sensor', _OFFON),
    (21, 1, 'AI Navigator', 'AI Vision', _LEVEL),
    (70, 1, 'Gaming', 'Screen Size', {0: 'Auto', 1: '4:3', 2: '16:9', 3: '1:1', 4: '21:9', 5: '16:10',
                                      6: '32:9', 7: '24.5"', 8: '27"'}),
    (39, 1, 'Gaming', 'HDMI 2.1 function', {0: 'PC', 1: 'Console'}),
    (37, 1, 'Gaming', 'Display HDR', {0: 'True Black 500', 1: 'Peak 1300 nits', 2: 'EOTF Boost',
                                      3: 'Custom curve (True Black 500)', 4: 'Custom curve (Peak 1300)'}),
    (180, 1, 'Gaming', 'HDR Brightness', None),
    (34, 1, 'Gaming', 'MPRT', _OFFON),
    (40, 1, 'Gaming', 'Adaptive-Sync', _OFFON),
    (38, 1, 'Gaming', 'DSC', _OFFON),
    (35, 1, 'Gaming', 'Optix Scope', _OFFON),
    (36, 1, 'Gaming', 'Optix Scope ratio', {0: 'x1.5', 1: 'x2.0', 2: 'x2.5', 3: 'x3.0'}),
    (41, 1, 'Gaming', 'Game Timer', _OFFON),
    (42, 1, 'Gaming', 'Timer preset 1 min', None), (43, 1, 'Gaming', 'Timer preset 1 sec', None),
    (44, 1, 'Gaming', 'Timer preset 2 min', None), (45, 1, 'Gaming', 'Timer preset 2 sec', None),
    (46, 1, 'Gaming', 'Timer preset 3 min', None), (47, 1, 'Gaming', 'Timer preset 3 sec', None),
    (48, 1, 'Gaming', 'Timer preset 4 min', None), (49, 1, 'Gaming', 'Timer preset 4 sec', None),
    (50, 1, 'Gaming', 'Timer selected preset (index)', None),
    (51, 1, 'Gaming', 'Timer location', _LOC),
    (52, 4, 'Gaming', 'Timer position X', None),
    (56, 4, 'Gaming', 'Timer position Y', None),
    (60, 1, 'Gaming', 'Refresh Rate counter', _OFFON),
    (61, 1, 'Gaming', 'Refresh Rate location', _LOC),
    (62, 4, 'Gaming', 'Refresh Rate position X', None),
    (66, 4, 'Gaming', 'Refresh Rate position Y', None),
    (32, 1, 'Gaming', 'KVM: inputs on Type-B upstream', 'kvm'),
    (33, 1, 'Gaming', 'KVM: inputs on Type-C upstream', 'kvm'),
    (72, 1, 'Image', 'Brightness', None),
    (73, 1, 'Image', 'Contrast', None),
    (74, 1, 'Image', 'Sharpness', None),
    (81, 1, 'Image', 'Saturation', None),
    (75, 1, 'Image', 'Image Enhancement', _LEVEL),
    (76, 1, 'Image', 'Color Temperature', {0: '5000K', 1: '6500K', 2: '7500K', 3: '9300K',
                                           4: '10000K', 5: 'Customize'}),
    (77, 1, 'Image', 'Color custom R', None),
    (78, 1, 'Image', 'Color custom G', None),
    (79, 1, 'Image', 'Color custom B', None),
    (88, 1, 'Image', 'Gamma', {0: 'Native', 1: '1.8', 2: '2.0', 3: '2.2', 4: '2.4', 5: '2.6'}),
    (80, 1, 'Image', 'Low Blue Light', _OFFON),
    (82, 1, 'Image', '6-axis Red', None), (83, 1, 'Image', '6-axis Green', None),
    (84, 1, 'Image', '6-axis Blue', None), (85, 1, 'Image', '6-axis Cyan', None),
    (86, 1, 'Image', '6-axis Magenta', None), (87, 1, 'Image', '6-axis Yellow', None),
    (89, 1, 'Input', 'Input Source', _INPUTS),
    (91, 1, 'Input', 'Auto Scan', _OFFON),
    (90, 1, 'Input', 'Type-C PD Charge', _OFFON),
    (92, 1, 'PIP/PBP', 'PIP', _OFFON),
    (93, 1, 'PIP/PBP', 'PIP source', _INPUTS),
    (94, 1, 'PIP/PBP', 'PIP size', {0: 'Small', 1: 'Medium', 2: 'Large'}),
    (95, 1, 'PIP/PBP', 'PIP ratio', {0: 'Auto', 1: 'Full Screen'}),
    (96, 1, 'PIP/PBP', 'PIP location', _LOC),
    (97, 4, 'PIP/PBP', 'PIP position X (%)', None),
    (101, 4, 'PIP/PBP', 'PIP position Y (%)', None),
    (107, 1, 'PIP/PBP', 'PBP', _OFFON),
    (110, 1, 'PIP/PBP', 'PBP source', _INPUTS),
    (108, 1, 'PIP/PBP', 'PBP mode', {0: '1:1', 1: '3:1', 2: 'Customize'}),
    (105, 1, 'PIP/PBP', 'Display swap (momentary)', None),
    (106, 1, 'PIP/PBP', 'Audio swap (momentary)', None),
    (109, 1, 'PIP/PBP', 'PBP customize adjust (momentary)', None),
    (113, 1, 'OLED Care', 'Pixel Shift', {0: 'Slow', 1: 'Normal', 2: 'Fast'}),
    (114, 1, 'OLED Care', 'Protect Notice', {0: 'Auto', 1: 'Usage 24 hrs'}),
    (115, 1, 'OLED Care', 'Static Screen Detection', _OFFON),
    (116, 1, 'OLED Care', '  starting in (50/100 s, index ?)', None),
    (117, 1, 'OLED Care', '  time required (120/240 s, index ?)', None),
    (118, 1, 'OLED Care', '  reducing level', None),
    (119, 1, 'OLED Care', 'Multi Logo Detection', _OFFON), (120, 1, 'OLED Care', '  level', None),
    (121, 1, 'OLED Care', 'Taskbar Detection', _OFFON), (122, 1, 'OLED Care', '  level', None),
    (123, 1, 'OLED Care', 'Boundary Detection', _OFFON), (124, 1, 'OLED Care', '  level', None),
    (125, 1, 'OLED Care', 'V-Split Detection', _OFFON), (126, 1, 'OLED Care', '  level', None),
    (178, 1, 'OLED Care', 'Multi Icon Detection', _OFFON), (179, 1, 'OLED Care', '  level', None),
    (127, 1, 'OLED Care', 'Auto DIM Control', _OFFON),
    (128, 1, 'OLED Care', '  starting speed', {0: 'Slow', 1: 'Fast'}),
    (129, 1, 'OLED Care', '  reducing speed', {0: 'Slow', 1: 'Fast'}),
    (130, 1, 'OLED Care', '  reducing level', None),
    (134, 4, 'System', 'OSD position X', None),
    (138, 4, 'System', 'OSD position Y', None),
    (143, 1, 'System', 'OSD transparency', None),
    (144, 1, 'System', 'OSD timeout (s)', None),
    (142, 1, 'System', 'OSD rotate (hidden on X36)', {0: '0°', 1: '-90°', 2: '+90°'}),
    (132, 1, 'System', 'Mystic Light', {0: 'Off', 1: 'MSI-Mystic Light', 2: 'MSI-Glow Sync', '?': True}),
    (133, 1, 'System', 'RGB brightness', None),
    (176, 1, 'System', 'Audio volume', None),
    (177, 1, 'System', 'Audio mute', _OFFON),
    (151, 1, 'System', 'Info On Screen', _OFFON),
    (146, 1, 'System', 'HDMI CEC', _OFFON),
    (131, 1, 'System', 'Power LED', _OFFON),
    (145, 1, 'System', 'Ultra Low Power', _OFFON),
    (147, 1, 'System', 'Navi key Up', _NAVI),
    (148, 1, 'System', 'Navi key Down', _NAVI),
    (149, 1, 'System', 'Navi key Left', _NAVI),
    (150, 1, 'System', 'Navi key Right', _NAVI),
]

# Behbuff: per-feature status byte '0' greyed / '1' enabled / '2' hidden (X36.cs:1468-1721)
X36_STATUS = [
    (14, 'AI Vision'), (15, 'AI Care Sensor (feature present)'), (16, 'AI Care Sensor Active Mode'),
    (17, 'Wake on Approach'), (18, 'Lock on Leave'), (19, 'Adaptive Dim'), (20, 'AI Brightness'),
    (21, 'AI Light Sensor'), (24, 'MPRT'), (25, 'Optix Scope (+ratio)'), (26, 'Display HDR'),
    (27, 'DSC'), (29, 'Adaptive-Sync'), (30, 'Game Timer'), (31, 'Refresh Rate counter'),
] + [(32 + i, f'Screen Size {n}') for i, n in enumerate(
    ('Auto', '4:3', '16:9', '1:1', '21:9', '16:10', '32:9', '24.5"', '27"'))] + [
    (42 + i, f'Mode {n}') for i, n in enumerate(
    ('Eco', 'User', 'Premium Color', 'FPS', 'Racing', 'RTS', 'RPG', 'Black-White', 'sRGB',
     'Adobe RGB', 'Display P3'))] + [
    (53, 'Brightness'), (54, 'Contrast'), (55, 'Sharpness'), (56, 'Image Enhancement'),
    (57, 'Color Temperature'), (58, 'Low Blue Light'), (59, 'Saturation'), (60, '6-axis colour'),
    (61, 'Gamma'), (64, 'Type-C PD Charge'), (66, 'PIP / PBP'), (88, 'Power LED'),
    (89, 'Mystic Light'), (91, 'OSD rotate'), (94, 'Ultra Low Power'), (97, 'Info On Screen'),
    (98, 'Color Temperature "Customize"'),
]
_STATUS = {0x30: 'greyed', 0x31: 'enabled', 0x32: 'hidden'}


def decode_setting(buf, idx, width, opts):
    raw = buf[idx:idx + width]
    if width == 1:
        b = raw[0]
        if b == 0xFF:
            return 'n/a (0xFF)', raw
        if b < 0x30:
            return f'? raw 0x{b:02X}', raw
        v = b - 0x30
    else:
        if not all(0x30 <= c <= 0x39 for c in raw):
            return f'? raw {raw.hex(" ")}', raw
        v = int(raw.decode('ascii'))
    if opts == 'kvm':
        names = [n for bit, n in ((1, 'HDMI1'), (2, 'HDMI2'), (4, 'DP'), (8, 'Type-C')) if v & bit]
        return f'{v} = {"+".join(names) or "none"}', raw
    if opts:
        name = opts.get(v)
        mark = ' (?)' if opts.get('?') else ''
        return (f'{v} = {name}{mark}' if name is not None else f'{v} (unknown value)'), raw
    return str(v), raw


def print_settings(get, beh):
    log(f'Settings buffer: header {get[:6]!r}, terminator @185 = 0x{get[185]:02X} '
        f'({"ok" if get[185] == 0x0D else "UNEXPECTED"})')
    group = None
    for idx, width, grp, label, opts in X36_SETTINGS:
        if grp != group:
            group = grp
            log(f'  [{grp}]')
        text, raw = decode_setting(get, idx, width, opts)
        log(f'    {idx:3d}  {label:40s} {text:32s} ({raw.hex(" ")})')
    if beh is not None:
        log(f'Feature status buffer: header {beh[:6]!r}  (greyed = present but disabled right now)')
        for idx, label in X36_STATUS:
            b = beh[idx]
            log(f'    {idx:3d}  {label:40s} {_STATUS.get(b, f"? 0x{b:02X}")}')
    known = ({i for i, w, *_ in X36_SETTINGS for i in range(i, i + w)} | set(range(6)) | {185}
             | {9, 10, 11, 111, 112})           # unused by the app / copies of 105-106
    extra = [(i, get[i]) for i in range(LONG_LEN) if i not in known and get[i] not in (0x00, 0xFF)]
    if extra:
        log('  settings bytes not in the X36 map (index=value): '
            + ', '.join(f'{i}=0x{v:02X}' for i, v in extra))


def _hexdump(tag, b):
    for o in range(0, len(b), 32):
        log(f'  {tag} {o:3d}: {b[o:o + 32].hex(" ")}')


def _give_to_sudo_user(path):
    uid, gid = os.environ.get('SUDO_UID'), os.environ.get('SUDO_GID')
    if os.geteuid() == 0 and uid and gid:
        try:
            os.chown(path, int(uid), int(gid))
        except OSError:
            pass


def cmd_settings_dump(a):
    if a.from_prefix:                                   # offline decode of an earlier dump
        get = _read(a.from_prefix + '_get.bin', 'rb')
        beh_path = a.from_prefix + '_beh.bin'
        beh = _read(beh_path, 'rb') if os.path.exists(beh_path) else None
        log(f'Decoding saved dump {a.from_prefix}_get.bin')
        print_settings(get, beh)
        return 0

    m = open_monitor(a.hidraw)                          # refuses if OpenRGB etc. hold the node
    try:
        n = m.node
        size = n.report_sizes.get(('feat', 0x11))
        log(f'Monitor {n}')
        if size != LONG_LEN:
            raise ToolError(f'feature report 0x11 is {size} bytes in the HID descriptor, expected '
                            f'{LONG_LEN}; not sending LongCMD requests')
        model = bytes(m.uart('5800140\r'))
        if len(model) < 10 or model[9] < 0x30:
            raise ToolError(f'model query returned {model[:12].hex(" ")} (monitor in standby?)')
        md = model_by_index(model[9])
        is_x36 = model[9] - 0x30 == X36_TYPE
        log(f'  [ OK ] {md if md else "model index 0x%02X" % model[9]}, feature report 0x11 = {LONG_LEN} B, '
            f'scaler FW "{m.fw_version().decode("latin-1")}"')
        if not is_x36:
            log('  [NOTE] the setting index map is only known for the X36: the buffers are saved and '
                'hex-dumped, not decoded')
            a.raw = True
        log('Reading settings (LongCMD GET "5800<00") and feature status (GET "5800<10"); '
            'nothing is written to the monitor')
        get = m.long_get(*LONG_GET_ALL)
        beh = m.long_get(*LONG_GET_BEH)
    finally:
        m.close()

    prefix = a.out or os.path.join('backups', time.strftime('settings_%Y%m%d_%H%M%S'))
    if os.path.dirname(prefix):
        os.makedirs(os.path.dirname(prefix), exist_ok=True)
    for suffix, data in (('_get.bin', get), ('_beh.bin', beh)):
        with open(prefix + suffix, 'wb') as f:
            f.write(data)
        _give_to_sudo_user(prefix + suffix)
    log(f'Saved {prefix}_get.bin (sha256 {sha256(get)[:16]}…) and {prefix}_beh.bin')
    if is_x36:
        print_settings(get, beh)
    if a.raw:
        _hexdump('get', get)
        _hexdump('beh', beh)
    return 0


def maybe_inhibit():
    """Re-exec under systemd-inhibit so the PC does not sleep during a write."""
    if os.environ.get('MSI_X36_INHIBITED') or not shutil.which('systemd-inhibit'):
        return
    os.environ['MSI_X36_INHIBITED'] = '1'
    args = ['systemd-inhibit', '--what=sleep:idle:shutdown:handle-lid-switch',
            '--who=msi_monitor_fw', '--why=monitor firmware update', '--mode=block',
            sys.executable, os.path.abspath(sys.argv[0])] + sys.argv[1:]
    try:
        os.execvp('systemd-inhibit', args)
    except OSError:
        pass


def main():
    global TRACE, LOGF
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--hidraw', help='monitor MCU hidraw node (default: auto)')
    p.add_argument('--sensor-hidraw', help='sensor hidraw node (default: auto)')
    p.add_argument('--trace', action='store_true', help='print every HID packet to stderr')
    p.add_argument('--log', help='append a log to this file')
    sp = p.add_subparsers(dest='cmd', required=True)

    q = sp.add_parser('models', help='list the models in the registry and what this tool supports')
    q.add_argument('--all', action='store_true', help='include models without any firmware update')
    q = sp.add_parser('check-files', help='offline checks of firmware files (model taken from the file)')
    q.add_argument('files', nargs='+')
    q.add_argument('--model', help='also require the files to be for this model (name or code)')
    q = sp.add_parser('info', help='passive identification (MCU queries, device list, model support)')
    q.add_argument('--sensor', action='store_true', help='also read sensor registers (no flash access)')
    q = sp.add_parser('scaler-probe', help='scaler checks without writing (enters ISP, scaler restarts)')
    q.add_argument('--file', help='scaler .bin to check against the monitor')
    q.add_argument('--dump', help='also dump the whole SPI flash to this file (Realtek, MediaTek)')
    q.add_argument('--backup-prefix', help='Novatek: file prefix for the EDID / colour / SN backups')
    q.add_argument('--no-isp', action='store_true', help='Novatek: only the read-only backups, no ISP')
    q.add_argument('--yes', action='store_true', help='Novatek/MediaTek: do not ask before entering ISP')
    q = sp.add_parser('scaler-flash', help='flash the scaler (Realtek only; runs all probe checks first)')
    q.add_argument('file')
    q.add_argument('--backup', required=True, help='flash backup: verified if it exists, created otherwise')
    q.add_argument('--yes', action='store_true', help='do not ask for confirmation')
    q.add_argument('--dry-run', action='store_true', help='run every check and the backup step, write nothing')
    q = sp.add_parser('scaler-reset', help='leave a stuck ISP session (scaler restarts)')
    q.add_argument('--family', choices=('realtek', 'novatek-uart', 'novatek-i2c', 'mtk'),
                   help='scaler family when the monitor cannot be identified (stuck scaler)')
    q = sp.add_parser('sensor-probe', help='read-only AI Care sensor checks')
    q.add_argument('--file', help='sensor .bin to compare')
    q.add_argument('--dump', help='also dump 256 KiB of sensor flash to this file')
    q.add_argument('--wait', type=int, default=0, metavar='SEC', help='wait for the sensor to appear on USB')
    q = sp.add_parser('sensor-flash', help='flash the AI Care sensor (runs all probe checks first)')
    q.add_argument('file')
    q.add_argument('--backup', required=True, help='flash backup: verified if it exists, created otherwise')
    q.add_argument('--yes', action='store_true', help='do not ask for confirmation')
    q.add_argument('--dry-run', action='store_true', help='run every check and the backup step, write nothing')
    q.add_argument('--wait', type=int, default=0, metavar='SEC', help='wait for the sensor to appear on USB')
    q = sp.add_parser('settings-dump', help='read-only: read all OSD settings (LongCMD) and decode them')
    q.add_argument('--out', help='file prefix for <prefix>_get.bin/_beh.bin (default backups/settings_<time>)')
    q.add_argument('--raw', action='store_true', help='also hex-dump both 256-byte buffers')
    q.add_argument('--from', dest='from_prefix', metavar='PREFIX',
                   help='decode a saved dump (<PREFIX>_get.bin) without touching the monitor')
    a = p.parse_args()

    TRACE = a.trace
    if a.cmd in ('scaler-flash', 'sensor-flash'):
        maybe_inhibit()
    if a.log:
        LOGF = open(a.log, 'a')
        LOGF.write(f'\n=== {time.strftime("%Y-%m-%d %H:%M:%S")} {" ".join(sys.argv)}\n')
    for d in (getattr(a, 'dump', None), getattr(a, 'backup', None)):
        if d and os.path.dirname(d):
            os.makedirs(os.path.dirname(d), exist_ok=True)
    fn = {'models': cmd_models, 'check-files': cmd_check_files, 'info': cmd_info,
          'scaler-probe': cmd_scaler_probe,
          'scaler-flash': cmd_scaler_flash, 'scaler-reset': cmd_scaler_reset,
          'sensor-probe': cmd_sensor_probe, 'sensor-flash': cmd_sensor_flash,
          'settings-dump': cmd_settings_dump}[a.cmd]
    try:
        return fn(a) or 0
    except ToolError as e:
        log(f'ERROR: {e}')
        return 1
    except KeyboardInterrupt:
        log('interrupted')
        return 130


if __name__ == '__main__':
    sys.exit(main())
