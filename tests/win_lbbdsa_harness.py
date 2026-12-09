#!/usr/bin/env python3
"""
tests/win_lbbdsa_harness.py — Live Windows VM LBBDSA Verification Harness for GreenDPI Circumvention.

Executes inside GitHub Actions `windows-latest` (Administrator):
  1. Stages isolated test config (proxy_port=18080, system_proxy=0, adapter_enabled=1, adapter_auto_route=0)
     so the real Wintun adapter & proxy engine are tested without disrupting runner networking.
  2. Launches the real compiled `SingGreenRouter.exe` GUI process.
  3. Verifies real Wintun virtual network adapter creation ("DPI Circumvention", 10.77.0.1).
  4. Runs a live Mock-DPI TLS Server (resets on intact SNI, passes on surgically split SNI) and drives
     a 2.2 KB Post-Quantum ML-KEM TLS 1.3 ClientHello + 20-connection concurrent burst through 127.0.0.1:18080.
  5. Samples real Win32 memory, handle, GDI, and USER object counts (GetProcessMemoryInfo / GetGuiResources).
  6. Captures crisp native Win32/GDI+ GUI screenshots of all 4 tabs via PrintWindow (PW_RENDERFULLCONTENT).
  7. Enforces strict process-tree teardown (WM_CLOSE + taskkill /F /T) and confirms 0 lingering processes.
"""

import ctypes
from ctypes import wintypes
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib

# ---------------- Pure-Python PNG Writer (Zero External Dependencies) ----------------
def save_bgra_png(path: str, width: int, height: int, bgra: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        row = bgra[y * stride : (y + 1) * stride]
        # BGRA -> RGB
        rgb = bytearray(width * 3)
        rgb[0::3] = row[2::4]
        rgb[1::3] = row[1::4]
        rgb[2::3] = row[0::4]
        raw_rows.extend(rgb)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6))
        + chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png)


# ---------------- Win32 Memory / Handle / GDI / PrintWindow Helpers ----------------
class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivateUsage", ctypes.c_size_t),
    ]


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", wintypes.LONG),
        ("biHeight", wintypes.LONG),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", wintypes.LONG),
        ("biYPelsPerMeter", wintypes.LONG),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


def sample_win32_resources(pid: int) -> dict:
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    k32 = ctypes.windll.kernel32
    psapi = ctypes.windll.psapi
    u32 = ctypes.windll.user32
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return {"error": f"OpenProcess failed for pid={pid}"}
    try:
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(pmc)
        psapi.GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
        hc = wintypes.DWORD(0)
        k32.GetProcessHandleCount(h, ctypes.byref(hc))
        gdi = u32.GetGuiResources(h, 0)   # GR_GDIOBJECTS
        usr = u32.GetGuiResources(h, 1)   # GR_USEROBJECTS
        return {
            "working_set_mb": round(pmc.WorkingSetSize / (1024 * 1024), 2),
            "private_mb": round(pmc.PrivateUsage / (1024 * 1024), 2),
            "peak_ws_mb": round(pmc.PeakWorkingSetSize / (1024 * 1024), 2),
            "handles": int(hc.value),
            "gdi_objects": int(gdi),
            "user_objects": int(usr),
        }
    finally:
        k32.CloseHandle(h)


def find_main_hwnd(pid: int) -> int:
    u32 = ctypes.windll.user32
    found = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def enum_cb(hwnd, _lp):
        wpid = wintypes.DWORD(0)
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
        if wpid.value == pid and u32.IsWindowVisible(hwnd):
            buf = ctypes.create_unicode_buffer(256)
            u32.GetWindowTextW(hwnd, buf, 256)
            if "GreenTunnel" in buf.value:
                found.append(hwnd)
        return True

    u32.EnumWindows(enum_cb, 0)
    return found[0] if found else 0


def capture_hwnd_png(hwnd: int, out_png: str) -> tuple:
    u32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    rect = wintypes.RECT()
    u32.GetWindowRect(hwnd, ctypes.byref(rect))
    w = max(1, rect.right - rect.left)
    h = max(1, rect.bottom - rect.top)

    hdc_win = u32.GetWindowDC(hwnd)
    hdc_mem = gdi32.CreateCompatibleDC(hdc_win)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_win, w, h)
    old = gdi32.SelectObject(hdc_mem, hbmp)

    PW_RENDERFULLCONTENT = 0x00000002
    ok = u32.PrintWindow(hwnd, hdc_mem, PW_RENDERFULLCONTENT)
    if not ok:
        u32.PrintWindow(hwnd, hdc_mem, 0)

    bmi = BITMAPINFOHEADER()
    bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.biWidth = w
    bmi.biHeight = -h  # top-down DIB
    bmi.biPlanes = 1
    bmi.biBitCount = 32
    bmi.biCompression = 0  # BI_RGB

    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(hdc_mem, hbmp, 0, h, buf, ctypes.byref(bmi), 0)

    gdi32.SelectObject(hdc_mem, old)
    gdi32.DeleteObject(hbmp)
    gdi32.DeleteDC(hdc_mem)
    u32.ReleaseDC(hwnd, hdc_win)

    raw = buf.raw
    save_bgra_png(out_png, w, h, raw)
    # Count non-black pixels to prove rendering succeeded (no blank/black capture!)
    non_black = sum(1 for i in range(0, len(raw), 16) if raw[i] or raw[i+1] or raw[i+2])
    return w, h, non_black


def click_client(hwnd: int, x: int, y: int) -> None:
    u32 = ctypes.windll.user32
    WM_LBUTTONDOWN = 0x0201
    WM_LBUTTONUP = 0x0202
    MK_LBUTTON = 0x0001
    lparam = (y << 16) | (x & 0xFFFF)
    u32.PostMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, lparam)
    time.sleep(0.05)
    u32.PostMessageW(hwnd, WM_LBUTTONUP, 0, lparam)


# ---------------- Post-Quantum ClientHello & Mock-DPI Server ----------------
def build_pq_client_hello(sni: str = "nyaa.si", pad_bytes: int = 2050) -> bytes:
    sb = sni.encode("ascii")
    sni_list = struct.pack(">HBH", len(sb) + 3, 0, len(sb)) + sb
    sni_ext = struct.pack(">HH", 0x0000, len(sni_list)) + sni_list
    # Fake ML-KEM/Kyber key_share extension padding
    pad_ext = struct.pack(">HH", 0x0033, pad_bytes) + (b"\xAB" * pad_bytes)
    exts = sni_ext + pad_ext

    inner = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + struct.pack(">H", len(exts))
        + exts
    )
    hs = b"\x01" + struct.pack(">I", len(inner))[1:] + inner
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    return rec


class MockDpiServer:
    """Rejects connections if intact SNI appears in the first TCP recv(), passes when cleanly split."""
    def __init__(self, expected_len: int, blocked_sni: bytes = b"nyaa.si"):
        self.expected_len = expected_len
        self.blocked_sni = blocked_sni
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(64)
        self.sock.settimeout(0.5)
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.records = []
        self.thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass

    def _serve(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        conn.settimeout(3.0)
        chunks = []
        total = 0
        try:
            while total < self.expected_len:
                data = conn.recv(65536)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
            first_has_intact_sni = bool(chunks) and (self.blocked_sni in chunks[0])
            full = b"".join(chunks)
            full_has_sni = self.blocked_sni in full
            with self.lock:
                self.records.append({
                    "chunk_count": len(chunks),
                    "chunk_lens": [len(c) for c in chunks],
                    "total_bytes": total,
                    "first_has_intact_sni": first_has_intact_sni,
                    "full_has_sni": full_has_sni,
                })
            if first_has_intact_sni:
                # Simulate ISP DPI TCP RST on unsplit SNI
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return
            conn.sendall(b"GREENDPI_OK_200")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


def proxy_connect_test(proxy_port: int, target_host: str, target_port: int, payload: bytes) -> bytes:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
    s.settimeout(5.0)
    try:
        req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode()
        s.sendall(req)
        hdr = b""
        while b"\r\n\r\n" not in hdr:
            chunk = s.recv(1024)
            if not chunk:
                break
            hdr += chunk
        if b"200" not in hdr.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"Proxy CONNECT failed: {hdr!r}")
        s.sendall(payload)
        resp = s.recv(1024)
        return resp
    finally:
        s.close()


def main():
    exe_path = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "SingGreenRouter.exe")
    ev_dir = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "lbbdsa_evidence")
    os.makedirs(ev_dir, exist_ok=True)
    app_dir = os.path.dirname(exe_path)

    # Write isolated safe test config matching src/config.hpp + router_config.ini
    ini_path = os.path.join(app_dir, "router_config.ini")
    with open(ini_path, "w", encoding="utf-8") as f:
        f.write(
            "[GreenTunnel]\n"
            "host=127.0.0.1\n"
            "proxy_port=18080\n"
            "system_proxy=0\n"
            "fragment_enabled=1\n"
            "fragment_size=40\n"
            "fragment_delay_ms=10\n"
            "tls_records=0\n"
            "sni_midpoint=1\n"
            "dns_mode=doh\n"
            "turn_on_at_launch=1\n"
            "auto_firewall=0\n"
            "[Adapter]\n"
            "adapter_enabled=1\n"
            "adapter_auto_route=0\n"
            "adapter_persist=0\n"
            "adapter_name=DPI Circumvention\n"
            "adapter_ip=10.77.0.1\n"
            "adapter_mask=255.255.255.252\n"
        )

    report = {"checks": {}, "screenshots": [], "passed": False}
    proc = None
    mock = None

    try:
        print(f"[LBBDSA] Launching {exe_path} ...")
        proc = subprocess.Popen([exe_path], cwd=app_dir)

        # Wait for proxy port 18080
        ready = False
        for _ in range(40):
            try:
                with socket.create_connection(("127.0.0.1", 18080), timeout=0.3):
                    ready = True
                    break
            except OSError:
                time.sleep(0.25)
        assert ready, "SingGreenRouter.exe failed to bind 127.0.0.1:18080 within 10s"
        time.sleep(1.5)

        # 1. Baseline Win32 memory / handle / GDI snapshot
        res_base = sample_win32_resources(proc.pid)
        print("[LBBDSA] Baseline Win32 resources:", res_base)

        # 2. Check real Wintun virtual adapter creation via PowerShell
        ps = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetAdapter | Where-Object { $_.Name -like '*DPI Circumvention*' } | Select-Object Name,Status,InterfaceIndex,LinkSpeed | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=15
        )
        wintun_info = ps.stdout.strip()
        print("[LBBDSA] Wintun adapter query:", wintun_info or "(none)")
        report["checks"]["wintun_adapter"] = {
            "pass": "DPI Circumvention" in wintun_info,
            "raw": wintun_info,
        }

        # 3. Live Mock-DPI 2.2 KB Post-Quantum ClientHello Test + 20-Connection Burst
        pq_ch = build_pq_client_hello("nyaa.si", 2050)
        mock = MockDpiServer(len(pq_ch), b"nyaa.si")
        mock.start()

        # Detect runner primary non-loopback IPv4 so MixedProxyServer's physical NIC bind connects cleanly
        s_probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s_probe.connect(("1.1.1.1", 53))
            target_host = s_probe.getsockname()[0]
        except Exception:
            target_host = "127.0.0.1"
        finally:
            s_probe.close()
        print(f"[LBBDSA] Mock-DPI target endpoint: {target_host}:{mock.port}", flush=True)

        resp1 = proxy_connect_test(18080, target_host, mock.port, pq_ch)
        assert resp1 == b"GREENDPI_OK_200", f"Unexpected Mock-DPI response: {resp1!r}"

        # 20-connection concurrent stress burst
        burst_ok = [0]
        burst_lock = threading.Lock()
        def worker():
            if proxy_connect_test(18080, target_host, mock.port, pq_ch) == b"GREENDPI_OK_200":
                with burst_lock:
                    burst_ok[0] += 1
        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)

        assert burst_ok[0] == 20, f"Expected 20/20 burst pass, got {burst_ok[0]}/20"
        rec0 = mock.records[0]
        assert not rec0["first_has_intact_sni"], "DPI FAILURE: intact SNI leaked in first segment!"
        assert rec0["full_has_sni"], "Reassembly failure: SNI missing from full payload!"
        assert rec0["chunk_count"] <= 5, f"Over-fragmentation regression: {rec0['chunk_count']} segments!"
        report["checks"]["mock_dpi_surgical_sni"] = {
            "pass": True,
            "client_hello_bytes": len(pq_ch),
            "first_conn_chunks": rec0["chunk_count"],
            "first_conn_chunk_lens": rec0["chunk_lens"],
            "burst_passed": f"{burst_ok[0]}/20",
        }
        print("[LBBDSA] Mock-DPI Surgical SNI Split PASS:", report["checks"]["mock_dpi_surgical_sni"])

        # 4. Post-burst Win32 resource leak check
        time.sleep(0.8)
        res_post = sample_win32_resources(proc.pid)
        print("[LBBDSA] Post-burst Win32 resources:", res_post)
        mem_ok = res_post.get("private_mb", 999) < 150.0
        hdl_ok = res_post.get("handles", 9999) < 1000
        gdi_ok = res_post.get("gdi_objects", 9999) < 500
        report["checks"]["win32_memory_handles"] = {
            "pass": bool(mem_ok and hdl_ok and gdi_ok),
            "baseline": res_base,
            "post_burst": res_post,
        }
        assert mem_ok and hdl_ok and gdi_ok, f"Resource leak/threshold failure: {res_post}"

        # 5. Live Native Win32/GDI+ GUI Screenshot Capture across all 4 tabs
        hwnd = find_main_hwnd(proc.pid)
        print(f"[LBBDSA] Main HWND: {hwnd:#x}")
        assert hwnd != 0, "Could not find visible SingGreenRouter main window"
        tabs = [
            ("tab0_greentunnel.png", 125, 368),
            ("tab1_adapter_profile.png", 125, 412),
            ("tab2_service_deps.png", 125, 456),
            ("tab3_live_console.png", 125, 500),
        ]
        for fname, cx, cy in tabs:
            click_client(hwnd, cx, cy)
            time.sleep(0.45)
            out_png = os.path.join(ev_dir, fname)
            w_px, h_px, non_black = capture_hwnd_png(hwnd, out_png)
            print(f"[LBBDSA] Captured {fname}: {w_px}x{h_px}, non_black_samples={non_black}")
            assert non_black > 500, f"Screenshot {fname} appears blank/black!"
            report["screenshots"].append({"file": fname, "width": w_px, "height": h_px, "non_black_samples": non_black})

        report["checks"]["gui_screenshots"] = {"pass": len(report["screenshots"]) == 4, "count": 4}
        report["passed"] = all(c["pass"] for c in report["checks"].values())
        assert report["passed"], f"One or more LBBDSA checks failed: {report['checks']}"

    except Exception as e:
        import traceback
        print("[LBBDSA] ERROR:", repr(e), flush=True)
        print(traceback.format_exc(), flush=True)
        report["error"] = repr(e)
        report["passed"] = False
    finally:
        if mock:
            mock.stop()
        # Strict Privacy & Anti-Spam Process-Tree Teardown
        if proc:
            try:
                hwnd = find_main_hwnd(proc.pid)
                if hwnd:
                    ctypes.windll.user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
                proc.wait(timeout=3)
            except Exception:
                pass
        subprocess.run(["taskkill", "/F", "/T", "/IM", "SingGreenRouter.exe"], capture_output=True)
        time.sleep(0.5)
        chk = subprocess.run(["tasklist", "/FI", "IMAGENAME eq SingGreenRouter.exe"], capture_output=True, text=True)
        zero_lingering = "SingGreenRouter.exe" not in chk.stdout
        report["checks"]["strict_teardown"] = {"pass": zero_lingering}
        print(f"[LBBDSA] Strict teardown zero lingering processes: {zero_lingering}")

        # Copy trace log if present
        trace_src = os.path.join(app_dir, "logs", "sing_green_router_trace.log")
        if os.path.isfile(trace_src):
            with open(trace_src, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
            with open(os.path.join(ev_dir, "trace_excerpt.log"), "w", encoding="utf-8") as f:
                f.writelines(lines[-200:])

        with open(os.path.join(ev_dir, "lbbdsa_report.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        if not report["passed"] or not zero_lingering:
            sys.exit(1)

    print("[LBBDSA] ALL WINDOWS VM LIVE CHECKS PASSED!")


if __name__ == "__main__":
    main()
