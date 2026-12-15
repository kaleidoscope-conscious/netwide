#!/usr/bin/env python3
"""
Wave Lens — GPU-Accelerated Real-Time Network Telemetry Visualizer.

Renders live packet streams (via the tshark engine from Wireshark) or synthetic
telemetry onto a double-buffered OpenGL 3.3 feedback loop with adaptive PPS
decay, Gold Noise sub-pixel film grain, and Rec. 601 luminance clamping.

A Wireshark-style HUD lists the real packets as they arrive, including source,
destination, protocol, length, and RF/802.11 metadata (signal, channel,
frequency, SSID) when the capture carries radiotap headers.

When a webcam is available it is used as a live backdrop. A HOG person detector
anchors a torso-locked aura and expanding wave rings around whoever is on
camera, while the packet particles keep flowing over the top.
"""

import argparse
import collections
import math
import random
import re
import subprocess
import sys
import threading
import time
import zlib
from typing import Any, Deque, List, NamedTuple, Optional, Tuple

import moderngl
import numpy as np
import pygame


# Protocol color palette (RGB normalized 0.0 - 1.0)
PROTOCOL_COLORS = {
    "TCP": (0.05, 0.95, 0.80),      # Electric Cyan
    "TLS": (0.20, 0.75, 1.00),      # Ice Blue
    "HTTP": (0.30, 1.00, 0.55),     # Phosphor Mint
    "UDP": (1.00, 0.42, 0.08),      # Amber Flare
    "QUIC": (1.00, 0.65, 0.15),     # Warm Gold
    "DNS": (0.85, 0.35, 1.00),      # Ultraviolet
    "ICMP": (1.00, 0.18, 0.30),     # Crimson Alert
    "ARP": (0.95, 0.90, 0.40),      # Pale Sodium
    "802.11": (0.40, 0.60, 1.00),   # Radiotap Blue
    "WLAN": (0.40, 0.60, 1.00),     # Radiotap Blue
    "BEACON": (0.55, 0.85, 1.00),   # Beacon Sky
    "EAPOL": (1.00, 0.35, 0.75),    # Key Exchange Magenta
    "LLDP": (0.65, 0.55, 1.00),     # Link Layer Violet
    "MDNS": (0.75, 0.40, 1.00),     # Multicast Purple
    "DHCP": (0.95, 0.55, 0.95),     # Lease Pink
    "NTP": (1.00, 0.85, 0.40),      # Clock Gold
    "SSH": (0.30, 1.00, 0.85),      # Secure Mint
    "DEFAULT": (0.55, 0.65, 0.78),  # Steel Mist
}


class PacketRecord(NamedTuple):
    """One decoded packet, including the RF metadata tshark can provide."""

    src: str
    dst: str
    length: int
    protocol: str
    timestamp: float = 0.0
    source: str = ""
    destination: str = ""
    info: str = ""
    signal_dbm: Optional[float] = None
    frequency_mhz: Optional[int] = None
    channel: Optional[int] = None
    ssid: str = ""
    bssid: str = ""


# Column order produced by run.sh's tshark -T fields invocation.
TSHARK_FIELDS = (
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "frame.len",
    "_ws.col.Protocol",
    "_ws.col.Source",
    "_ws.col.Destination",
    "_ws.col.Info",
    "wlan_radio.signal_dbm",
    "wlan_radio.frequency",
    "wlan_radio.channel",
    "wlan.ssid",
    "wlan.bssid",
)


def _optional_float(value: str) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _optional_int(value: str) -> Optional[int]:
    number = _optional_float(value)
    return int(number) if number is not None else None


def signal_strength_fraction(dbm: Optional[float]) -> float:
    """Map a dBm reading (-90 weak .. -30 strong) to a 0..1 strength meter."""
    if dbm is None:
        return 0.0
    return max(0.0, min(1.0, (float(dbm) + 90.0) / 60.0))


def format_packet_size(length: int) -> str:
    if length >= 1024:
        return f"{length / 1024.0:5.1f}K"
    return f"{length:5d}B"


def parse_tshark_line(line: str) -> Optional[PacketRecord]:
    """Parse one tab-separated tshark row into a PacketRecord.

    ``_ws.col.Info`` is free-form and may itself contain tabs. The row is
    re-joined around that column before the fixed RF columns are read.
    """
    if not line:
        return None
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) < 5:
        return None

    expected = len(TSHARK_FIELDS)
    surplus = max(0, len(parts) - expected)
    if surplus:
        info = "\t".join(parts[7 : 8 + surplus])
        parts = parts[:7] + [info] + parts[8 + surplus :]

    def field(index: int) -> str:
        return parts[index].strip() if index < len(parts) else ""

    try:
        length = int(field(3)) if field(3) else 64
    except ValueError:
        length = 64

    src = field(1)
    dst = field(2)
    source = field(5) or src
    destination = field(6) or dst
    protocol = field(4) or "DEFAULT"

    return PacketRecord(
        src=src,
        dst=dst,
        length=length,
        protocol=protocol,
        timestamp=_optional_float(field(0)) or 0.0,
        source=source,
        destination=destination,
        info=field(7),
        signal_dbm=_optional_float(field(8)),
        frequency_mhz=_optional_int(field(9)),
        channel=_optional_int(field(10)),
        ssid=field(11),
        bssid=field(12),
    )


def detect_vram_mb() -> int:
    """Query available GPU video memory in MB; default conservatively to 256MB."""
    try:
        output = subprocess.check_output(
            ["glxinfo"], stderr=subprocess.DEVNULL, text=True, timeout=2
        )
        match = re.search(r"Video memory:\s*(\d+)\s*MB", output, re.IGNORECASE)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return 256


def protocol_to_color(proto: str) -> Tuple[float, float, float]:
    """Map a protocol label to its corresponding RGB signature."""
    upper = proto.upper()
    for key, rgb in PROTOCOL_COLORS.items():
        if key != "DEFAULT" and key in upper:
            return rgb
    return PROTOCOL_COLORS["DEFAULT"]


def ip_to_angle(ip_addr: str) -> float:
    """Deterministically map an IP address string to a radial emission angle."""
    if not ip_addr:
        return random.uniform(0.0, 2.0 * math.pi)
    digest = zlib.crc32(ip_addr.encode("utf-8", errors="ignore")) & 0xFFFFFFFF
    return (digest / 0xFFFFFFFF) * 2.0 * math.pi


class PacketParticleSystem:
    """Vectorized NumPy particle simulation with ring-buffer allocation."""

    def __init__(self, max_particles: int, aspect_ratio: float) -> None:
        self.max_particles = max_particles
        self.aspect_ratio = aspect_ratio
        self.cursor = 0

        # State arrays in Normalized Device Coordinates (-1.0 to 1.0)
        self.pos = np.zeros((max_particles, 2), dtype=np.float32)
        self.vel = np.zeros((max_particles, 2), dtype=np.float32)
        self.life = np.zeros(max_particles, dtype=np.float32)
        self.decay_rate = np.full(max_particles, 0.015, dtype=np.float32)
        self.base_color = np.zeros((max_particles, 3), dtype=np.float32)

        # Packed GPU upload buffer: [x, y, r, g, b]
        self.gpu_buffer = np.zeros((max_particles, 5), dtype=np.float32)

    def spawn_batch(self, packets: List[PacketRecord]) -> None:
        """Inject a batch of decoded packets as travelling telemetry particles."""
        if not packets:
            return

        count = min(len(packets), self.max_particles)
        indices = (np.arange(count) + self.cursor) % self.max_particles
        self.cursor = (self.cursor + count) % self.max_particles

        angles = np.empty(count, dtype=np.float32)
        speeds = np.empty(count, dtype=np.float32)
        colors = np.empty((count, 3), dtype=np.float32)
        decays = np.empty(count, dtype=np.float32)

        for i in range(count):
            record = packets[i]
            src_ip, dst_ip, pkt_len, proto = record[:4]
            base_angle = ip_to_angle(src_ip)
            spread = ((ip_to_angle(dst_ip) - math.pi) * 0.15)
            angles[i] = base_angle + spread

            # Smaller packets travel faster; large frames carry heavier momentum
            clamped_len = max(40, min(int(pkt_len), 9000))
            norm_mass = (clamped_len - 40) / 8960.0
            speeds[i] = 0.0035 + (1.0 - norm_mass) * 0.0085
            decays[i] = 0.008 + (1.0 - norm_mass) * 0.012

            color = np.asarray(protocol_to_color(proto), dtype=np.float32)
            # Stronger RF signal produces a brighter, more confident trace.
            signal = getattr(record, "signal_dbm", None)
            if signal is not None:
                color = color * (0.55 + 0.75 * signal_strength_fraction(signal))
            colors[i] = color

        self.pos[indices, 0] = np.cos(angles) * 0.015 / self.aspect_ratio
        self.pos[indices, 1] = np.sin(angles) * 0.015
        self.vel[indices, 0] = (np.cos(angles) * speeds) / self.aspect_ratio
        self.vel[indices, 1] = np.sin(angles) * speeds
        self.life[indices] = 1.0
        self.decay_rate[indices] = decays
        self.base_color[indices] = colors

    def step(self, dt: float) -> np.ndarray:
        """Advance particle positions and fade out expired trails."""
        active = self.life > 0.0
        if not np.any(active):
            self.gpu_buffer[:, 2:5] = 0.0
            return self.gpu_buffer

        step_scale = dt * 60.0
        self.pos[active] += self.vel[active] * step_scale

        # Subtle curl / orbital drift for organic signal flow
        vx = self.vel[active, 0].copy()
        vy = self.vel[active, 1].copy()
        curl = 0.004 * step_scale
        self.vel[active, 0] = vx - vy * curl
        self.vel[active, 1] = vy + vx * curl

        self.life[active] -= self.decay_rate[active] * step_scale
        np.clip(self.life, 0.0, 1.0, out=self.life)

        # Bounce gently at viewport edges
        out_x = np.abs(self.pos[:, 0]) > 0.99
        out_y = np.abs(self.pos[:, 1]) > 0.99
        self.vel[out_x, 0] *= -0.8
        self.vel[out_y, 1] *= -0.8

        self.gpu_buffer[:, 0:2] = self.pos
        self.gpu_buffer[:, 2:5] = self.base_color * self.life[:, np.newaxis]
        return self.gpu_buffer


class PacketHud:
    """Wireshark-style live packet list with an RF/802.11 signal panel.

    The HUD is drawn with pygame's font rasterizer into an RGBA surface, then
    uploaded as a texture and composited by the OpenGL renderer.
    """

    MAX_ROWS = 11
    REFRESH_INTERVAL = 0.10

    def __init__(self, source_label: str = "live") -> None:
        self.source_label = source_label
        self.records: Deque[PacketRecord] = collections.deque(maxlen=self.MAX_ROWS)
        self.rf_history: Deque[float] = collections.deque(maxlen=56)
        self.rf_signal: Optional[float] = None
        self.rf_frequency: Optional[int] = None
        self.rf_channel: Optional[int] = None
        self.rf_ssid = ""
        self.rf_bssid = ""
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_counts: collections.Counter = collections.Counter()
        self._dirty = True
        self._last_render = 0.0

        pygame.font.init()
        try:
            self.font = pygame.font.SysFont(
                "dejavusansmono,liberationmono,monospace", 14
            )
            self.small_font = pygame.font.SysFont(
                "dejavusansmono,liberationmono,monospace", 12
            )
            self.title_font = pygame.font.SysFont(
                "dejavusansmono,liberationmono,monospace", 14, bold=True
            )
        except Exception:  # pragma: no cover - depends on host fonts
            self.font = pygame.font.Font(None, 18)
            self.small_font = pygame.font.Font(None, 16)
            self.title_font = pygame.font.Font(None, 18)
            self.title_font.set_bold(True)

    def add_batch(self, records: List[PacketRecord]) -> None:
        if not records:
            return
        self._dirty = True
        self.records.extend(records)
        for record in records:
            self.total_packets += 1
            self.total_bytes += record.length
            self.protocol_counts[record.protocol] += 1
            signal = getattr(record, "signal_dbm", None)
            if signal is not None:
                self.rf_signal = signal
                self.rf_history.append(signal)
            if getattr(record, "frequency_mhz", None):
                self.rf_frequency = record.frequency_mhz
            if getattr(record, "channel", None) is not None:
                self.rf_channel = record.channel
            if getattr(record, "ssid", ""):
                self.rf_ssid = record.ssid
            if getattr(record, "bssid", ""):
                self.rf_bssid = record.bssid

    def due(self, now: float) -> bool:
        if self._dirty:
            return True
        return (now - self._last_render) >= self.REFRESH_INTERVAL

    def _fit(self, text: str, font: Any, max_width: int) -> str:
        if font.size(text)[0] <= max_width:
            return text
        while text and font.size(text + "..")[0] > max_width:
            text = text[:-1]
        return text + ".."

    @staticmethod
    def _format_time(timestamp: float) -> str:
        if timestamp <= 0.0:
            return "--:--:--.---"
        whole = int(timestamp)
        millis = int((timestamp - whole) * 1000.0)
        return time.strftime("%H:%M:%S", time.localtime(whole)) + f".{millis:03d}"

    @staticmethod
    def _protocol_rgb(proto: str) -> Tuple[int, int, int]:
        r, g, b = protocol_to_color(proto)
        return int(r * 255), int(g * 255), int(b * 255)

    @staticmethod
    def _signal_rgb(dbm: Optional[float]) -> Tuple[int, int, int]:
        fraction = signal_strength_fraction(dbm)
        if fraction >= 0.66:
            return 70, 235, 150
        if fraction >= 0.33:
            return 245, 195, 80
        return 240, 90, 90

    def render_surface(
        self, now: float, screen_width: int, pps: float = 0.0
    ) -> pygame.Surface:
        panel_width = min(max(700, int(screen_width * 0.72)), 1060)
        rf_width = 248 if panel_width >= 840 else 0
        line_height = self.font.get_linesize() + 2
        panel_height = 50 + 18 + self.MAX_ROWS * line_height + 26

        surface = pygame.Surface((panel_width, panel_height), pygame.SRCALPHA)
        surface.fill((0, 0, 0, 0))
        pygame.draw.rect(
            surface,
            (4, 9, 16, 198),
            surface.get_rect(),
            border_radius=10,
        )
        pygame.draw.rect(
            surface,
            (60, 190, 210, 160),
            surface.get_rect(),
            width=1,
            border_radius=10,
        )

        # Title bar
        summary = (
            f"{self.total_packets} pkts  {format_packet_size(self.total_bytes)}"
        )
        summary_surface = self.small_font.render(summary, True, (150, 175, 195))
        surface.blit(
            summary_surface, (panel_width - summary_surface.get_width() - 14, 11)
        )
        title = f"WIRESHARK LIVE  -  {self.source_label}"
        title = self._fit(
            title,
            self.title_font,
            panel_width - summary_surface.get_width() - 44,
        )
        surface.blit(self.title_font.render(title, True, (110, 235, 220)), (14, 9))
        pygame.draw.line(
            surface,
            (55, 160, 180, 110),
            (12, 32),
            (panel_width - 12, 32),
        )

        # Column headers
        list_right = panel_width - rf_width
        header_y = 38
        headers = (
            ("TIME", 14),
            ("PROTO", 112),
            ("SOURCE  ->  DESTINATION", 190),
            ("BYTES", list_right - 74),
        )
        for label, x in headers:
            surface.blit(
                self.small_font.render(label, True, (105, 140, 165)), (x, header_y)
            )

        row_y = 56
        for display_index, record in enumerate(reversed(self.records)):
            y = row_y + display_index * line_height
            if display_index == 0:
                pygame.draw.rect(
                    surface,
                    (30, 72, 78, 198),
                    (8, y - 2, list_right - 16, line_height),
                    border_radius=4,
                )
            elif display_index % 2 == 0:
                pygame.draw.rect(
                    surface,
                    (10, 18, 30, 198),
                    (8, y - 2, list_right - 16, line_height),
                )

            self._draw_row(
                surface,
                record,
                y,
                list_right,
                display_index == 0,
                show_signal=rf_width == 0,
            )

        if not self.records:
            waiting = self.small_font.render(
                "Waiting for packets from tshark...", True, (140, 160, 180)
            )
            surface.blit(waiting, (14, row_y + 4))

        # Footer statistics
        footer_y = panel_height - 22
        top_protocols = "  ".join(
            f"{name}:{count}"
            for name, count in self.protocol_counts.most_common(5)
        )
        footer = f"PPS {pps:7.1f}   TOP {top_protocols}"
        surface.blit(self.small_font.render(footer, True, (120, 150, 172)), (14, footer_y))

        if rf_width:
            self._draw_rf_panel(
                surface, panel_width - rf_width, rf_width, panel_height, now
            )

        self._dirty = False
        self._last_render = now
        return surface

    def _draw_row(
        self,
        surface: pygame.Surface,
        record: PacketRecord,
        y: int,
        list_right: int,
        newest: bool,
        show_signal: bool,
    ) -> None:
        rgb = self._protocol_rgb(record.protocol)
        if newest:
            rgb = tuple(min(255, channel + 30) for channel in rgb)

        time_label = self._format_time(record.timestamp)
        surface.blit(self.font.render(time_label, True, (135, 160, 180)), (14, y))
        protocol = self._fit(record.protocol.upper(), self.font, 70)
        surface.blit(self.font.render(protocol, True, rgb), (112, y))

        size_width = 64
        signal_width = 66 if show_signal else 0
        signal_x = list_right - 10 - size_width - signal_width
        size_x = list_right - 10 - size_width
        route_width = max(120, (signal_x if show_signal else size_x) - 190 - 8)

        source = record.source or record.src or "?"
        destination = record.destination or record.dst or "?"
        route = self._fit(f"{source}  ->  {destination}", self.font, route_width)
        surface.blit(self.font.render(route, True, (205, 222, 235)), (190, y))

        size_text = format_packet_size(record.length)
        size_surface = self.font.render(size_text, True, (160, 180, 195))
        surface.blit(size_surface, (size_x, y))

        if show_signal and record.signal_dbm is not None:
            signal = f"{record.signal_dbm:4.0f}dBm"
            surface.blit(
                self.small_font.render(
                    signal, True, self._signal_rgb(record.signal_dbm)
                ),
                (signal_x, y + 2),
            )

    def _draw_rf_panel(
        self,
        surface: pygame.Surface,
        panel_x: int,
        panel_width: int,
        panel_height: int,
        now: float,
    ) -> None:
        pygame.draw.line(
            surface,
            (55, 160, 180, 110),
            (panel_x, 38),
            (panel_x, panel_height - 10),
        )
        left = panel_x + 14
        surface.blit(
            self.title_font.render("RF / 802.11", True, (110, 235, 220)), (left, 42)
        )

        signal = self.rf_signal
        strength = signal_strength_fraction(signal)
        if signal is None:
            reading = "-- dBm"
        else:
            reading = f"{signal:4.0f} dBm"
        reading_surface = self.font.render(
            reading, True, self._signal_rgb(signal)
        )
        surface.blit(reading_surface, (left, 62))

        # Five-segment signal meter
        bar_width = (panel_width - 32) // 5
        for index in range(5):
            filled = strength > (index + 0.15) / 5.0
            color = self._signal_rgb(signal) if filled else (45, 62, 78)
            pygame.draw.rect(
                surface,
                color,
                (left + index * bar_width, 82, bar_width - 4, 8),
                border_radius=2,
            )

        channel = self.rf_channel
        frequency = self.rf_frequency
        if frequency:
            frequency_label = f"{frequency / 1000.0:.3f} GHz"
        else:
            frequency_label = "-- GHz"
        channel_label = f"CH {channel}" if channel is not None else "CH --"
        surface.blit(
            self.small_font.render(
                f"{channel_label}   {frequency_label}", True, (175, 195, 212)
            ),
            (left, 98),
        )

        ssid = self._fit(self.rf_ssid or "SSID hidden", self.small_font, panel_width - 28)
        surface.blit(
            self.small_font.render(f"SSID {ssid}", True, (170, 215, 225)),
            (left, 116),
        )
        bssid = self._fit(
            self.rf_bssid or "BSSID --", self.small_font, panel_width - 28
        )
        surface.blit(
            self.small_font.render(bssid, True, (125, 150, 172)), (left, 132)
        )

        # Live signal sparkline
        chart = pygame.Rect(left, 152, panel_width - 28, 52)
        pygame.draw.rect(surface, (8, 16, 24, 180), chart, border_radius=4)
        pygame.draw.rect(surface, (45, 70, 88, 180), chart, width=1, border_radius=4)
        if len(self.rf_history) >= 2:
            values = list(self.rf_history)
            low = min(-95.0, min(values))
            high = max(-25.0, max(values))
            span = max(1.0, high - low)
            points = []
            for index, value in enumerate(values):
                x = chart.x + 4 + (chart.width - 8) * index / (len(values) - 1)
                y = chart.bottom - 5 - (chart.height - 10) * (value - low) / span
                points.append((int(x), int(y)))
            pygame.draw.lines(
                surface, self._signal_rgb(self.rf_signal), False, points, 2
            )
        else:
            surface.blit(
                self.small_font.render("no RF metadata", True, (100, 120, 140)),
                (left + 8, 170),
            )

        hint = "radiotap 802.11 frames carry RF"
        surface.blit(
            self.small_font.render(hint, True, (88, 108, 128)),
            (left, 212),
        )

    def protocol_summary(self) -> str:
        return " ".join(
            f"{name}:{count}" for name, count in self.protocol_counts.most_common(4)
        )


class PersonAnchor:
    """Smoothed torso anchor in normalized camera UV space (origin bottom-left)."""

    DEFAULT_CENTER = (0.5, 0.42)
    DEFAULT_HALF = (0.18, 0.34)

    def __init__(self) -> None:
        self.center = np.array(self.DEFAULT_CENTER, dtype=np.float32)
        self.half = np.array(self.DEFAULT_HALF, dtype=np.float32)
        self.last_seen = 0.0
        self.detected = False
        self._lock = threading.Lock()

    def observe(
        self,
        center: Tuple[float, float],
        half: Tuple[float, float],
        now: float,
    ) -> None:
        """Fuse a new detection into the smoothed anchor."""
        with self._lock:
            alpha = 0.28
            self.center += (np.asarray(center, dtype=np.float32) - self.center) * alpha
            self.half += (np.asarray(half, dtype=np.float32) - self.half) * alpha
            self.last_seen = now
            self.detected = True

    def resolve(self, now: float) -> Tuple[np.ndarray, np.ndarray]:
        """Return a stable center/half-size, easing back to center when stale."""
        with self._lock:
            if self.detected and (now - self.last_seen) > 2.5:
                # Lost the person: drift back to a neutral anchor instead of snapping.
                alpha = 0.015
                self.center += (
                    np.asarray(self.DEFAULT_CENTER, dtype=np.float32) - self.center
                ) * alpha
                self.half += (
                    np.asarray(self.DEFAULT_HALF, dtype=np.float32) - self.half
                ) * alpha
            return self.center.copy(), self.half.copy()


class CameraFeed:
    """Background webcam capture plus person tracking for the wave aura.

    Uses OpenCV's HOG people detector when available (OpenCV 4.x) and falls
    back to background-subtraction motion blobs on builds that removed it.
    """

    def __init__(self, index: int = 0, person_detection: bool = True) -> None:
        self.available = False
        self.person = PersonAnchor()
        self._cv2: Optional[Any] = None
        self._cap: Optional[Any] = None
        self._hog: Optional[Any] = None
        self._bg_sub: Optional[Any] = None
        self._detector_kind: Optional[str] = None
        self._last_hog_seen = 0.0
        self._lock = threading.Lock()
        self._frame: Optional[np.ndarray] = None
        self._frame_id = 0
        self._gray: Optional[np.ndarray] = None
        self._running = True
        self._threads: List[threading.Thread] = []

        try:
            import cv2
        except Exception as exc:  # pragma: no cover - depends on host packages
            print(
                f"[!] OpenCV unavailable ({exc}); camera visuals disabled.",
                file=sys.stderr,
            )
            return

        try:
            cap = cv2.VideoCapture(index)
            if not cap.isOpened():
                cap.release()
                print(
                    f"[!] Could not open camera {index}; wave aura will use the screen center.",
                    file=sys.stderr,
                )
                return
            cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)
            cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)
            cap.set(cv2.CAP_PROP_FPS, 30)
            cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
        except Exception as exc:  # pragma: no cover - depends on host hardware
            print(f"[!] Camera initialization failed ({exc}).", file=sys.stderr)
            return

        self._cv2 = cv2
        self._cap = cap
        self.available = True

        if person_detection:
            try:
                hog = cv2.HOGDescriptor()
                hog.setSVMDetector(cv2.HOGDescriptor_getDefaultPeopleDetector())
                self._hog = hog
            except Exception:
                pass  # OpenCV 5 removed HOGDescriptor from some wheels.

            try:
                # Also maintain a motion model: HOG misses seated or partial
                # bodies, so motion blobs take over whenever HOG goes quiet.
                self._bg_sub = cv2.createBackgroundSubtractorMOG2(
                    history=250, varThreshold=25, detectShadows=False
                )
            except Exception:
                pass

            if self._hog is not None:
                self._detector_kind = "hog+motion" if self._bg_sub else "hog"
            elif self._bg_sub is not None:
                self._detector_kind = "motion"
            else:
                print(
                    "[!] Person detector unavailable; using center anchor.",
                    file=sys.stderr,
                )
            if self._detector_kind is not None:
                print(f"[*] Person tracker: {self._detector_kind}", file=sys.stderr)

        capture_thread = threading.Thread(
            target=self._capture_worker, name="camera-capture", daemon=True
        )
        capture_thread.start()
        self._threads.append(capture_thread)
        if self._detector_kind is not None:
            detect_thread = threading.Thread(
                target=self._detect_worker, name="camera-detect", daemon=True
            )
            detect_thread.start()
            self._threads.append(detect_thread)

    def _capture_worker(self) -> None:
        assert self._cap is not None and self._cv2 is not None
        cv2 = self._cv2
        failures = 0
        while self._running:
            try:
                ok, bgr = self._cap.read()
            except Exception:
                if not self._running:
                    break
                ok, bgr = False, None
            if not ok or bgr is None:
                failures += 1
                if failures > 120:
                    if self._running:
                        print("[!] Camera stream stopped responding.", file=sys.stderr)
                    self._running = False
                    break
                time.sleep(0.01)
                continue
            failures = 0
            try:
                # GL textures are bottom-up, so flip once here and sample upright.
                rgb = cv2.flip(cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB), 0)
                gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
                height, width = gray.shape[:2]
                if width > 960:
                    scale = 960.0 / float(width)
                    gray = cv2.resize(
                        gray,
                        (960, max(1, int(round(height * scale)))),
                        interpolation=cv2.INTER_AREA,
                    )
            except Exception:
                continue
            with self._lock:
                self._frame = rgb
                self._frame_id += 1
                self._gray = gray

    def _detect_worker(self) -> None:
        interval = 0.12 if self._detector_kind == "motion" else 0.35
        while self._running:
            time.sleep(interval)
            with self._lock:
                gray = self._gray
            if gray is None:
                continue
            now = time.monotonic()
            try:
                hog_result = self._detect_hog(gray) if self._hog is not None else None
                motion_result = (
                    self._detect_motion(gray) if self._bg_sub is not None else None
                )
            except Exception:
                continue

            if hog_result is not None:
                self._last_hog_seen = now
                result = hog_result
            elif (now - self._last_hog_seen) > 0.8:
                # HOG has gone quiet (or is unavailable): follow the largest
                # upright motion blob so seated/partial bodies still get an aura.
                result = motion_result
            else:
                result = None

            if result is not None:
                self.person.observe(result[0], result[1], now)

    def _detect_hog(
        self, gray: np.ndarray
    ) -> Optional[Tuple[Tuple[float, float], Tuple[float, float]]]:
        assert self._hog is not None
        rects, weights = self._hog.detectMultiScale(
            gray, winStride=(8, 8), padding=(8, 8), scale=1.05
        )
        if len(rects) == 0:
            return None

        weights_flat = np.ravel(weights)
        height, width = gray.shape[:2]
        best_score = -1.0
        best_box: Optional[Tuple[float, float, float, float]] = None
        for idx, (x, y, w, h) in enumerate(rects):
            weight = float(weights_flat[idx]) if idx < weights_flat.size else 1.0
            center_x = x + w * 0.5
            center_bonus = 1.0 - min(
                1.0, abs(center_x - width * 0.5) / (width * 0.5)
            ) * 0.35
            score = float(w * h) * weight * center_bonus
            if score > best_score:
                best_score = score
                best_box = (float(x), float(y), float(w), float(h))

        if best_box is None:
            return None
        x, y, w, h = best_box
        center = ((x + w * 0.5) / width, 1.0 - (y + h * 0.42) / height)
        half = (
            max(0.10, min(0.45, (w * 0.62) / width)),
            max(0.18, min(0.75, (h * 0.60) / height)),
        )
        return center, half

    def _detect_motion(
        self, gray: np.ndarray
    ) -> Optional[Tuple[Tuple[float, float], Tuple[float, float]]]:
        assert self._bg_sub is not None and self._cv2 is not None
        cv2 = self._cv2
        foreground = self._bg_sub.apply(gray)
        foreground = cv2.GaussianBlur(foreground, (5, 5), 0)
        _, mask = cv2.threshold(foreground, 200, 255, cv2.THRESH_BINARY)
        kernel = np.ones((5, 5), dtype=np.uint8)
        mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, kernel)
        mask = cv2.dilate(mask, kernel, iterations=3)

        contours, _ = cv2.findContours(
            mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE
        )
        if not contours:
            return None
        blob = max(contours, key=cv2.contourArea)
        height, width = gray.shape[:2]
        if cv2.contourArea(blob) < 0.008 * width * height:
            return None

        x, y, w, h = cv2.boundingRect(blob)
        if h < w * 0.8:  # ignore wide horizontal motion such as passing traffic
            return None

        center = ((x + w * 0.5) / width, 1.0 - (y + h * 0.48) / height)
        half = (
            max(0.09, min(0.45, (w * 0.70) / width)),
            max(0.16, min(0.75, (h * 0.62) / height)),
        )
        return center, half

    def snapshot(self) -> Tuple[Optional[np.ndarray], int]:
        """Return the latest RGB frame reference and its monotonic frame id."""
        with self._lock:
            return self._frame, self._frame_id

    def anchor(self, now: float) -> Tuple[np.ndarray, np.ndarray]:
        return self.person.resolve(now)

    def close(self) -> None:
        self._running = False
        if self._cap is not None:
            try:
                self._cap.release()
            except Exception:
                pass
        # Join workers so OpenCV is not torn down underneath a live capture.
        for thread in self._threads:
            if thread.is_alive() and thread is not threading.current_thread():
                thread.join(timeout=1.0)


class WaveLensRenderer:
    """ModernGL double-buffered FBO visualizer with Noir post-processing."""

    def __init__(self, width: int, height: int, max_particles: int) -> None:
        pygame.init()
        pygame.display.set_caption("Wave Lens — Real-Time Telemetry")

        pygame.display.gl_set_attribute(pygame.GL_CONTEXT_MAJOR_VERSION, 3)
        pygame.display.gl_set_attribute(pygame.GL_CONTEXT_MINOR_VERSION, 3)
        pygame.display.gl_set_attribute(
            pygame.GL_CONTEXT_PROFILE_MASK, pygame.GL_CONTEXT_PROFILE_CORE
        )

        self.width = width
        self.height = height
        self.screen = pygame.display.set_mode(
            (width, height), pygame.OPENGL | pygame.DOUBLEBUF | pygame.RESIZABLE
        )
        self.ctx = moderngl.create_context()
        self.ctx.enable(moderngl.PROGRAM_POINT_SIZE | moderngl.BLEND)
        self.ctx.blend_func = (moderngl.SRC_ALPHA, moderngl.ONE)

        # Adaptive VRAM resolution scaling for constrained integrated GPUs
        vram_mb = detect_vram_mb()
        render_scale = 0.75 if vram_mb < 300 else 1.0
        self.rw = max(320, int(width * render_scale))
        self.rh = max(240, int(height * render_scale))

        self.particles = PacketParticleSystem(max_particles, width / float(height))

        # Webcam backdrop texture (created lazily on the first captured frame)
        self.cam_tex = None
        self._camera_frame_id = -1
        self._camera_error_shown = False

        # 1. Particle Point-Sprite Shader
        self.particle_prog = self.ctx.program(
            vertex_shader="""
                #version 330
                in vec2 in_pos;
                in vec3 in_col;
                out vec3 v_col;
                void main() {
                    gl_Position = vec4(in_pos, 0.0, 1.0);
                    float intensity = max(in_col.r, max(in_col.g, in_col.b));
                    gl_PointSize = mix(1.5, 4.5, intensity);
                    v_col = in_col;
                }
            """,
            fragment_shader="""
                #version 330
                in vec3 v_col;
                out vec4 f_color;
                void main() {
                    vec2 coord = gl_PointCoord - vec2(0.5);
                    float r = length(coord) * 2.0;
                    if (r > 1.0) discard;
                    float falloff = pow(1.0 - r, 1.8);
                    f_color = vec4(v_col * falloff, falloff);
                }
            """,
        )

        self.vbo = self.ctx.buffer(reserve=max_particles * 5 * 4)
        self.vao = self.ctx.vertex_array(
            self.particle_prog, [(self.vbo, "2f 3f", "in_pos", "in_col")]
        )

        # 2. Double-Buffered FBOs for Trail Persistence
        self.tex_curr = self.ctx.texture((self.rw, self.rh), 4, dtype="f1")
        self.tex_prev = self.ctx.texture((self.rw, self.rh), 4, dtype="f1")
        for tex in (self.tex_curr, self.tex_prev):
            tex.filter = (moderngl.LINEAR, moderngl.LINEAR)
            tex.repeat_x = False
            tex.repeat_y = False

        self.fbo_curr = self.ctx.framebuffer(color_attachments=[self.tex_curr])
        self.fbo_prev = self.ctx.framebuffer(color_attachments=[self.tex_prev])

        for fbo in (self.fbo_curr, self.fbo_prev):
            fbo.use()
            self.ctx.clear(0.01, 0.012, 0.025, 1.0)

        # 3. Noir Feedback + Luminance Clamp + Vignette Post-Processor
        self.post_prog = self.ctx.program(
            vertex_shader="""
                #version 330
                in vec2 in_vert;
                in vec2 in_tex;
                out vec2 v_tex;
                void main() {
                    gl_Position = vec4(in_vert, 0.0, 1.0);
                    v_tex = in_tex;
                }
            """,
            fragment_shader="""
                #version 330
                uniform sampler2D PreviousFrame;
                uniform sampler2D CameraTex;
                uniform float Decay;
                uniform float Time;
                uniform vec2 TexelSize;
                uniform int UseCamera;
                in vec2 v_tex;
                out vec4 f_color;

                float gold_noise(vec2 xy, float seed) {
                    return fract(tan(distance(xy * 1.61803398875, xy) * seed) * 43758.5453);
                }

                void main() {
                    // Subtle Gold Noise sub-pixel jitter for film-grain motion trails
                    vec2 jitter = (vec2(
                        gold_noise(gl_FragCoord.xy, Time + 1.13),
                        gold_noise(gl_FragCoord.xy, Time + 2.71)
                    ) - 0.5) * TexelSize * 1.35;

                    // 4-tap micro-bloom around previous frame
                    vec3 prev = texture(PreviousFrame, v_tex + jitter).rgb * 0.60;
                    prev += texture(PreviousFrame, v_tex + vec2(TexelSize.x, 0.0)).rgb * 0.10;
                    prev += texture(PreviousFrame, v_tex - vec2(TexelSize.x, 0.0)).rgb * 0.10;
                    prev += texture(PreviousFrame, v_tex + vec2(0.0, TexelSize.y)).rgb * 0.10;
                    prev += texture(PreviousFrame, v_tex - vec2(0.0, TexelSize.y)).rgb * 0.10;

                    prev *= Decay;

                    // Rec. 601 Luminance Clamp to prevent white-out under traffic floods
                    float luma = dot(prev, vec3(0.299, 0.587, 0.114));
                    if (luma > 0.85) {
                        prev *= (0.85 / luma);
                    }

                    // Noir radial vignette
                    float dist = distance(v_tex, vec2(0.5));
                    float vignette = smoothstep(0.95, 0.25, dist);
                    vec3 base_noir = vec3(0.008, 0.010, 0.022);
                    vec3 scene = max(base_noir, prev * vignette);
                    vec3 col = scene;

                    if (UseCamera == 1) {
                        // Upright webcam backdrop, graded cool and dimmed so the
                        // additive telemetry trails stay legible on top.
                        vec3 cam = texture(CameraTex, v_tex).rgb;
                        float cam_luma = dot(cam, vec3(0.299, 0.587, 0.114));
                        vec3 graded = mix(vec3(cam_luma), cam, 0.55);
                        graded *= vec3(0.82, 0.94, 1.05);
                        graded *= 0.42 * mix(0.22, 1.0, vignette);
                        col = graded + max(vec3(0.0), scene - base_noir);
                    }

                    f_color = vec4(col, 1.0);
                }
            """,
        )

        quad_vertices = np.array(
            [
                -1.0, -1.0, 0.0, 0.0,
                 1.0, -1.0, 1.0, 0.0,
                -1.0,  1.0, 0.0, 1.0,
                 1.0,  1.0, 1.0, 1.0,
            ],
            dtype="f4",
        )
        self.quad_vbo = self.ctx.buffer(quad_vertices.tobytes())
        self.quad_vao = self.ctx.vertex_array(
            self.post_prog, [(self.quad_vbo, "2f 2f", "in_vert", "in_tex")]
        )

        # Keep the camera sampler off the trail sampler's texture unit.
        self.post_prog["CameraTex"].value = 1

        # 4. Person-Locked Wave Aura (additive, rendered after the particles)
        self.wave_prog = self.ctx.program(
            vertex_shader="""
                #version 330
                in vec2 in_vert;
                in vec2 in_tex;
                out vec2 v_uv;
                void main() {
                    gl_Position = vec4(in_vert, 0.0, 1.0);
                    v_uv = in_tex;
                }
            """,
            fragment_shader="""
                #version 330
                uniform vec2 CenterUv;
                uniform vec2 Radii;
                uniform float Aspect;
                uniform float Time;
                uniform float Intensity;
                in vec2 v_uv;
                out vec4 f_color;

                void main() {
                    // Work in height-normalized UV space so the aura stays oval
                    // around the detected torso on any window shape.
                    vec2 d = v_uv - CenterUv;
                    d.x *= Aspect;
                    float dist = length(d / max(Radii, vec2(0.001)));

                    // Expanding concentric rings
                    float phase = dist * 7.5 - Time * 1.8;
                    float ring = 0.5 + 0.5 * sin(phase);
                    ring = pow(ring, 6.0);

                    // Soft aura hugging the silhouette
                    float aura = exp(-pow((dist - 0.45) * 2.4, 2.0));

                    // Fade away from the body but hide the exact center
                    float envelope = exp(-max(dist - 0.6, 0.0) * 1.4)
                                   * smoothstep(0.0, 0.15, dist);
                    float vignette = mix(
                        0.45, 1.0,
                        smoothstep(0.95, 0.25, distance(v_uv, vec2(0.5)))
                    );
                    float strength = (ring * 0.85 + aura * 0.35)
                                   * envelope * vignette * Intensity;

                    vec3 cyan = vec3(0.05, 0.95, 0.80);
                    vec3 ice  = vec3(0.20, 0.75, 1.00);
                    vec3 col = mix(ice, cyan, smoothstep(0.2, 1.6, dist));
                    f_color = vec4(col, strength);
                }
            """,
        )
        self.wave_vao = self.ctx.vertex_array(
            self.wave_prog, [(self.quad_vbo, "2f 2f", "in_vert", "in_tex")]
        )

        # 5. Wireshark packet list + RF overlay
        self.hud_prog = self.ctx.program(
            vertex_shader="""
                #version 330
                in vec2 in_vert;
                in vec2 in_tex;
                uniform vec2 Offset;
                uniform vec2 Scale;
                out vec2 v_uv;
                void main() {
                    gl_Position = vec4(Offset + in_vert * Scale, 0.0, 1.0);
                    v_uv = in_tex;
                }
            """,
            fragment_shader="""
                #version 330
                uniform sampler2D HudTex;
                in vec2 v_uv;
                out vec4 f_color;
                void main() {
                    // pygame.image.tobytes(..., flipped=True) uploads bottom-up.
                    f_color = texture(HudTex, v_uv);
                }
            """,
        )
        self.hud_tex = None
        self._hud_error_shown = False

    def update_hud_texture(self, surface: Optional[pygame.Surface]) -> None:
        """Upload a freshly rendered pygame HUD surface, if one was supplied."""
        if surface is None:
            return
        try:
            width, height = surface.get_size()
            if self.hud_tex is None or self.hud_tex.size != (width, height):
                if self.hud_tex is not None:
                    self.hud_tex.release()
                self.hud_tex = self.ctx.texture((width, height), 4, dtype="f1")
                self.hud_tex.filter = (moderngl.LINEAR, moderngl.LINEAR)
                self.hud_tex.repeat_x = False
                self.hud_tex.repeat_y = False
            to_bytes = getattr(pygame.image, "tobytes", None)
            if to_bytes is None:  # pragma: no cover - older pygame
                to_bytes = pygame.image.tostring
            self.hud_tex.write(to_bytes(surface, "RGBA", True))
        except Exception as exc:  # pragma: no cover - depends on GPU/driver
            if not self._hud_error_shown:
                print(f"[!] HUD texture upload failed ({exc}).", file=sys.stderr)
                self._hud_error_shown = True
            self.hud_tex = None

    def update_camera_texture(self, frame: Optional[np.ndarray], frame_id: int) -> None:
        """Upload the latest upright RGB camera frame when it changes."""
        if frame is None or frame_id == self._camera_frame_id:
            return
        try:
            height, width = frame.shape[:2]
            if self.cam_tex is None or self.cam_tex.size != (width, height):
                if self.cam_tex is not None:
                    self.cam_tex.release()
                self.cam_tex = self.ctx.texture((width, height), 3, dtype="f1")
                self.cam_tex.filter = (moderngl.LINEAR, moderngl.LINEAR)
                self.cam_tex.repeat_x = False
                self.cam_tex.repeat_y = False
            self.cam_tex.write(np.ascontiguousarray(frame).tobytes())
            self._camera_frame_id = frame_id
        except Exception as exc:  # pragma: no cover - depends on GPU/driver
            if not self._camera_error_shown:
                print(f"[!] Camera texture upload failed ({exc}).", file=sys.stderr)
                self._camera_error_shown = True
            self.cam_tex = None

    @staticmethod
    def adaptive_decay(pps: float) -> float:
        """Shorten trail persistence automatically during high-PPS bursts."""
        base_decay = 0.955
        if pps <= 500.0:
            return base_decay
        return max(0.72, base_decay - ((pps - 500.0) / 25000.0))

    def render_frame(
        self,
        dt: float,
        pps: float,
        elapsed: float,
        camera_frame: Optional[np.ndarray] = None,
        camera_frame_id: int = -1,
        anchor: Optional[Tuple[np.ndarray, np.ndarray]] = None,
        waves: bool = False,
        hud_surface: Optional[pygame.Surface] = None,
        hud_visible: bool = True,
    ) -> None:
        """Composite decayed history, particles, aura, camera, and HUD to screen."""
        self.update_camera_texture(camera_frame, camera_frame_id)
        self.update_hud_texture(hud_surface)

        self.fbo_curr.use()
        self.ctx.viewport = (0, 0, self.rw, self.rh)

        # Pass 1: Decay previous FBO into current FBO
        self.ctx.disable(moderngl.BLEND)
        self.tex_prev.use(0)
        self.post_prog["PreviousFrame"].value = 0
        self.post_prog["UseCamera"].value = 0
        self.post_prog["Decay"].value = self.adaptive_decay(pps)
        self.post_prog["Time"].value = (elapsed % 60.0) + 1.0
        self.post_prog["TexelSize"].value = (1.0 / self.rw, 1.0 / self.rh)
        self.quad_vao.render(moderngl.TRIANGLE_STRIP)

        # Pass 2: Additively splat active packet particles onto current FBO
        self.ctx.enable(moderngl.BLEND)
        self.ctx.blend_func = (moderngl.SRC_ALPHA, moderngl.ONE)
        gpu_data = self.particles.step(dt)
        self.vbo.write(gpu_data.tobytes())
        self.vao.render(moderngl.POINTS)

        # Pass 3: Blit current FBO to default display framebuffer, using the
        # webcam as the backdrop when one is available.
        self.ctx.screen.use()
        self.ctx.viewport = (0, 0, self.width, self.height)
        self.ctx.disable(moderngl.BLEND)
        self.tex_curr.use(0)
        if self.cam_tex is not None:
            self.cam_tex.use(1)
            self.post_prog["UseCamera"].value = 1
        else:
            self.post_prog["UseCamera"].value = 0
        self.quad_vao.render(moderngl.TRIANGLE_STRIP)

        # Pass 4: Crisp additive wave rings locked to the detected torso.
        # Drawn straight to the screen so they stay legible over the camera
        # without accumulating into the packet-trail feedback buffer.
        if waves and anchor is not None:
            center, half = anchor
            aspect = self.width / float(self.height)
            self.ctx.enable(moderngl.BLEND)
            self.wave_prog["CenterUv"].value = (float(center[0]), float(center[1]))
            self.wave_prog["Radii"].value = (
                max(0.02, float(half[0]) * aspect),
                max(0.02, float(half[1])),
            )
            self.wave_prog["Aspect"].value = aspect
            self.wave_prog["Time"].value = elapsed
            self.wave_prog["Intensity"].value = 0.50 + min(0.35, pps / 12000.0)
            self.wave_vao.render(moderngl.TRIANGLE_STRIP)

        # Pass 5: Wireshark packet list + RF overlay, top-left, normal alpha.
        if hud_visible and self.hud_tex is not None:
            hud_width, hud_height = self.hud_tex.size
            margin = 16
            offset_x = -1.0 + (margin + hud_width * 0.5) * 2.0 / self.width
            offset_y = 1.0 - (margin + hud_height * 0.5) * 2.0 / self.height
            self.ctx.enable(moderngl.BLEND)
            self.ctx.blend_func = (
                moderngl.SRC_ALPHA,
                moderngl.ONE_MINUS_SRC_ALPHA,
            )
            self.hud_tex.use(0)
            self.hud_prog["HudTex"].value = 0
            self.hud_prog["Offset"].value = (offset_x, offset_y)
            self.hud_prog["Scale"].value = (
                hud_width / float(self.width),
                hud_height / float(self.height),
            )
            self.quad_vao.render(moderngl.TRIANGLE_STRIP)
            self.ctx.blend_func = (moderngl.SRC_ALPHA, moderngl.ONE)
            self.ctx.disable(moderngl.BLEND)

        pygame.display.flip()

        # Swap ping-pong buffers
        self.fbo_curr, self.fbo_prev = self.fbo_prev, self.fbo_curr
        self.tex_curr, self.tex_prev = self.tex_prev, self.tex_curr


def start_stdin_reader(
    queue: Deque[PacketRecord],
    lock: threading.Lock,
    stop_event: threading.Event,
) -> threading.Thread:
    """Read tab-separated Wireshark/tshark telemetry from stdin."""

    def worker() -> None:
        for raw_line in sys.stdin:
            if stop_event.is_set():
                break
            record = parse_tshark_line(raw_line)
            if record is None:
                continue
            with lock:
                queue.append(record)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return thread


def start_demo_generator(
    queue: Deque[PacketRecord],
    lock: threading.Lock,
    stop_event: threading.Event,
) -> threading.Thread:
    """Generate realistic multi-protocol + RF bursts for offline testing."""
    hosts = [f"10.0.0.{i}" for i in range(2, 24)]
    protocols = ["TCP", "TLS", "UDP", "QUIC", "DNS", "HTTP", "ICMP"]
    wifi_protocols = ["802.11", "BEACON", "EAPOL"]
    ssids = ["WaveLab-5G", "HomeNet", "IoT-Guest"]
    bssids = ["a4:2b:8c:11:04:20", "f0:9f:c2:8a:31:77", "3c:5a:b4:09:de:12"]

    def worker() -> None:
        while not stop_event.is_set():
            burst = random.randint(15, 90)
            batch = []
            for _ in range(burst):
                src = random.choice(hosts)
                dst = random.choice(hosts)
                proto = random.choices(
                    protocols, weights=[35, 25, 15, 10, 8, 5, 2], k=1
                )[0]
                size = random.randint(64, 1500)
                source = f"{src}:{random.randint(1024, 65535)}"
                destination = f"{dst}:{random.choice((80, 443, 53, 3478))}"

                signal: Optional[float] = None
                frequency: Optional[int] = None
                channel: Optional[int] = None
                ssid = ""
                bssid = ""
                if random.random() < 0.55:
                    # Simulate an 802.11 monitor-mode capture with radiotap.
                    proto = random.choice(wifi_protocols + [proto])
                    signal = random.uniform(-82.0, -34.0)
                    frequency = random.choice((2412, 2437, 2462, 5180, 5745))
                    channel = 6 if frequency == 2437 else random.choice(
                        (1, 11, 36, 149)
                    )
                    ssid = random.choice(ssids)
                    bssid = random.choice(bssids)

                batch.append(
                    PacketRecord(
                        src=src,
                        dst=dst,
                        length=size,
                        protocol=proto,
                        timestamp=time.time(),
                        source=source,
                        destination=destination,
                        info=f"{proto} demo frame",
                        signal_dbm=signal,
                        frequency_mhz=frequency,
                        channel=channel,
                        ssid=ssid,
                        bssid=bssid,
                    )
                )
            with lock:
                queue.extend(batch)
            time.sleep(0.016)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return thread


def main() -> int:
    parser = argparse.ArgumentParser(description="Wave Lens Network Telemetry Visualizer")
    parser.add_argument("--pipe", action="store_true", help="Read tshark TSV from stdin")
    parser.add_argument("--demo", action="store_true", help="Run synthetic traffic generator")
    parser.add_argument("--width", type=int, default=1280, help="Window width")
    parser.add_argument("--height", type=int, default=720, help="Window height")
    parser.add_argument("--particles", type=int, default=100000, help="Max particle pool")
    parser.add_argument(
        "--no-camera",
        action="store_true",
        help="Disable the webcam backdrop and person wave aura",
    )
    parser.add_argument(
        "--camera-index", type=int, default=0, help="Webcam device index (default 0)"
    )
    parser.add_argument(
        "--no-hud",
        action="store_true",
        help="Start with the live Wireshark packet/RF overlay hidden (toggle: H)",
    )
    parser.add_argument(
        "--source",
        default="live capture",
        help="Capture source label shown in the HUD (interface or pcap name)",
    )
    args = parser.parse_args()

    packet_queue: Deque[PacketRecord] = collections.deque(maxlen=50000)
    queue_lock = threading.Lock()
    stop_event = threading.Event()

    if args.demo or not args.pipe:
        start_demo_generator(packet_queue, queue_lock, stop_event)
    else:
        start_stdin_reader(packet_queue, queue_lock, stop_event)

    renderer = WaveLensRenderer(args.width, args.height, args.particles)
    hud = None if args.no_hud else PacketHud(args.source)
    hud_visible = hud is not None
    camera: Optional[CameraFeed] = None
    if not args.no_camera:
        camera = CameraFeed(args.camera_index)
        if not camera.available:
            print(
                "[!] Running without a webcam; wave aura is anchored to the screen center.",
                file=sys.stderr,
            )
    clock = pygame.time.Clock()
    start_time = time.monotonic()
    last_frame = start_time
    pps_window: Deque[Tuple[float, int]] = collections.deque()

    running = True
    try:
        while running:
            for event in pygame.event.get():
                if event.type == pygame.QUIT:
                    running = False
                elif event.type == pygame.KEYDOWN and event.key in (
                    pygame.K_ESCAPE,
                    pygame.K_q,
                ):
                    running = False
                elif (
                    event.type == pygame.KEYDOWN
                    and event.key == pygame.K_h
                    and hud is not None
                ):
                    hud_visible = not hud_visible
                elif event.type == pygame.VIDEORESIZE:
                    renderer.width = max(320, event.w)
                    renderer.height = max(240, event.h)
                    renderer.particles.aspect_ratio = (
                        renderer.width / float(renderer.height)
                    )

            now = time.monotonic()
            dt = min(0.05, max(0.001, now - last_frame))
            last_frame = now

            with queue_lock:
                batch = list(packet_queue)
                packet_queue.clear()

            if batch:
                renderer.particles.spawn_batch(batch)
                if hud is not None:
                    hud.add_batch(batch)
                pps_window.append((now, len(batch)))

            while pps_window and (now - pps_window[0][0]) > 1.0:
                pps_window.popleft()
            current_pps = float(sum(count for _, count in pps_window))

            camera_frame = None
            camera_frame_id = -1
            person_anchor = None
            if camera is not None:
                camera_frame, camera_frame_id = camera.snapshot()
                person_anchor = camera.anchor(now)

            hud_surface = None
            # Packets are still collected while hidden; H re-renders instantly.
            if hud is not None and hud_visible and hud.due(now):
                hud_surface = hud.render_surface(
                    now, renderer.width, pps=current_pps
                )

            renderer.render_frame(
                dt,
                current_pps,
                now - start_time,
                camera_frame=camera_frame,
                camera_frame_id=camera_frame_id,
                anchor=person_anchor,
                waves=camera is not None,
                hud_surface=hud_surface,
                hud_visible=hud_visible,
            )
            clock.tick(60)
    finally:
        stop_event.set()
        if camera is not None:
            camera.close()
        pygame.quit()

    return 0


if __name__ == "__main__":
    sys.exit(main())
