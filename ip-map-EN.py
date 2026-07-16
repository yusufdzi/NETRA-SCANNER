#!/usr/bin/env python3
"""

"""

import tkinter as tk
from tkinter import ttk
import json
import urllib.request
import threading
import time
import random
import math
import os
import platform
import subprocess
import re
import socket
from datetime import datetime

WORLD_GEOJSON_URL = "https://raw.githubusercontent.com/johan/world.geo.json/master/countries.geo.json"
GEOJSON_CACHE = "countries.geo.json"

def load_world_geojson():
    if os.path.exists(GEOJSON_CACHE):
        with open(GEOJSON_CACHE, "r", encoding="utf-8") as f:
            return json.load(f)
    try:
        print("[*] Loading world map from GitHub...")
        req = urllib.request.Request(WORLD_GEOJSON_URL, headers={"User-Agent": "HackerMap/7.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            with open(GEOJSON_CACHE, "w", encoding="utf-8") as f:
                json.dump(data, f)
            print(f"[+] World map loaded ({len(data['features'])} countries)")
            return data
    except:
        return {"type": "FeatureCollection", "features": []}

def get_own_ip():
    try:
        req = urllib.request.Request("https://api.ipify.org?format=json", headers={"User-Agent": "HackerMap/7.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())["ip"]
    except:
        return "0.0.0.0"

def get_own_ip_local():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def get_geo_data(ip):
    try:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,isp,org,as,query",
            headers={"User-Agent": "HackerMap/7.0"}
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode())
    except:
        return {"status": "fail"}

def is_private_ip(ip):
    try:
        parts = [int(x) for x in ip.split(".")]
        if parts[0] == 10: return True
        if parts[0] == 172 and 16 <= parts[1] <= 31: return True
        if parts[0] == 192 and parts[1] == 168: return True
        if parts[0] == 127: return True
        if parts[0] == 169 and parts[1] == 254: return True
        if parts[0] == 0: return True
        if parts[0] >= 224: return True
        return False
    except:
        return True

class ScannerEngine:
    @staticmethod
    def scan_arp():
        devices = {}
        try:
            result = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5, shell=True)
            for line in result.stdout.split("\n"):
                parts = line.strip().split()
                if len(parts) >= 3:
                    for part in parts:
                        if part.count(".") == 3 and all(p.isdigit() for p in part.split(".")):
                            ip = part
                            if not ip.startswith(("224.", "239.", "255.")):
                                devices[ip] = ip
        except:
            pass
        return list(devices.keys())
    
    @staticmethod
    def scan_netstat():
        ips = set()
        try:
            result = subprocess.run(["netstat", "-n"], capture_output=True, text=True, timeout=5, shell=True)
            for line in result.stdout.split("\n"):
                if "ESTABLISHED" in line:
                    for part in line.strip().split():
                        if part.count(".") >= 2 and part.count(":") >= 1:
                            ip_test = part.rsplit(":", 1)[0].strip("[]")
                            if ip_test.count(".") == 3:
                                if not is_private_ip(ip_test):
                                    ips.add(ip_test)
        except:
            pass
        return list(ips)
    
    @staticmethod
    def scan_powershell():
        ips = set()
        try:
            ps = 'Get-NetTCPConnection -State Established | Select-Object -ExpandProperty RemoteAddress'
            result = subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps], 
                                     capture_output=True, text=True, timeout=10)
            for line in result.stdout.split("\n"):
                ip = line.strip()
                if ip and ip.count(".") == 3 and not is_private_ip(ip):
                    ips.add(ip)
        except:
            pass
        return list(ips)
    
    @staticmethod
    def ping(host):
        try:
            try:
                ip = socket.gethostbyname(host)
            except:
                return None
            if platform.system() == "Windows":
                subprocess.run(["ping", "-n", "2", host], capture_output=True, timeout=10, shell=True)
            else:
                subprocess.run(["ping", "-c", "2", host], capture_output=True, timeout=10)
            return ip
        except:
            return None
    
    @staticmethod
    def traceroute(host):
        ips = []
        try:
            if platform.system() == "Windows":
                result = subprocess.run(["tracert", "-d", "-h", "5", host], 
                                         capture_output=True, text=True, timeout=30, shell=True)
                for line in result.stdout.split("\n"):
                    match = re.search(r'\d+\.\d+\.\d+\.\d+', line)
                    if match:
                        ip = match.group()
                        if not is_private_ip(ip) and ip not in ips:
                            ips.append(ip)
            else:
                result = subprocess.run(["traceroute", "-n", "-m", "5", host], 
                                         capture_output=True, text=True, timeout=30)
                for line in result.stdout.split("\n"):
                    parts = line.strip().split()
                    for part in parts:
                        if part.count(".") == 3 and not is_private_ip(part) and part not in ips:
                            ips.append(part)
        except:
            pass
        return ips
    
    @staticmethod
    def nslookup(host):
        try:
            result = subprocess.run(["nslookup", host], capture_output=True, text=True, timeout=10, shell=True)
            ips = []
            for line in result.stdout.split("\n"):
                match = re.search(r'Address(?:es)?:?\s+(\d+\.\d+\.\d+\.\d+)', line)
                if match:
                    ip = match.group(1)
                    if not is_private_ip(ip):
                        ips.append(ip)
            return ips
        except:
            return []

class HackerMapApp:
    def __init__(self, root):
        self.root = root
        self.root.title("NETRA v1.0")
        self.root.configure(bg="#050505")
        
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        self.root.geometry(f"{min(1200, screen_w-50)}x{min(700, screen_h-50)}")
        self.root.minsize(700, 500)
        
        self.world_data = load_world_geojson()
        self.own_ip = get_own_ip()
        self.own_ip_local = get_own_ip_local()
        self.own_geo = get_geo_data(self.own_ip)
        self.connections = []
        self.seen_ips = set()
        self.animation_phase = 0
        self.auto_scan_active = False
        self.auto_scan_thread = None
        self.log_entries = 0
        self.geo_cache = {}
        self.wlan_devices = []
        self.engine = ScannerEngine()
        
        self.zoom_level = 1.0
        self.zoom_target = 1.0
        self.zoom_animating = False
        self.pan_x = 0
        self.pan_y = 0
        self.pan_target_x = 0
        self.pan_target_y = 0
        self.drag_start_x = None
        self.drag_start_y = None
        self.drag_pan_x = 0
        self.drag_pan_y = 0
        
        self.tooltip_active = False
        self.tooltip_window = None
        self.tooltip_timer = None
        self.hovered_connection = None
        
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background="#050505")
        style.configure("TLabel", background="#050505", foreground="#00ff41")
        style.configure("TButton", background="#001a00", foreground="#00ff41",
                        borderwidth=1, relief="solid", font=("Consolas", 9))
        style.map("TButton", background=[("active", "#003300")])
        style.configure("Red.TLabel", foreground="#ff4444")
        style.configure("Green.TLabel", foreground="#00ff41")
        style.configure("Yellow.TLabel", foreground="#FFEE00")
        
        self.build_ui()
        
        if self.own_geo["status"] == "success":
            self.add_connection(self.own_ip, self.own_geo, is_self=True)
            self.log(f"OWN LOCATION: {self.own_ip} | {self.own_geo.get('city','?')}, {self.own_geo.get('country','?')}")
        
        self.log(f"LOCAL IP: {self.own_ip_local}")
        self.log("ZOOM: Scroll wheel | PAN: Drag on canvas | INFO: Hover with mouse")
        
        self.root.after(500, self.scan_wlan_now)
        self.root.after(100, self.init_world_map)
        self.root.after(200, self.start_auto_updates)
    
    def build_ui(self):
        self.main_frame = ttk.Frame(self.root)
        self.main_frame.pack(fill=tk.BOTH, expand=True, padx=4, pady=4)
        
        top = ttk.Frame(self.main_frame)
        top.pack(fill=tk.X, pady=(0, 4))
        
        ttk.Label(top, text="NETRA v1.0", font=("Consolas", 14, "bold"),
                  foreground="#00ff41").pack(side=tk.LEFT, padx=8)
        
        self.clock_label = ttk.Label(top, text="", font=("Consolas", 11), foreground="#00cc66")
        self.clock_label.pack(side=tk.RIGHT, padx=10)
        
        self.status_label = ttk.Label(top, text=f"IP: {self.own_ip}",
                                       font=("Consolas", 9), foreground="#00cc66")
        self.status_label.pack(side=tk.RIGHT, padx=15)
        
        status_bar = ttk.Frame(self.main_frame)
        status_bar.pack(fill=tk.X, pady=(0, 4))
        
        ttk.Label(status_bar, text="SCAN:", font=("Consolas", 9, "bold"),
                  foreground="#00ff41").pack(side=tk.LEFT, padx=5)
        
        self.scan_status = ttk.Label(status_bar, text="READY", font=("Consolas", 9, "bold"),
                                      style="Green.TLabel")
        self.scan_status.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(status_bar, text="| WLAN:", font=("Consolas", 9), foreground="#00cc66").pack(side=tk.LEFT, padx=10)
        self.wlan_count = ttk.Label(status_bar, text="0", font=("Consolas", 9, "bold"), style="Green.TLabel")
        self.wlan_count.pack(side=tk.LEFT, padx=2)
        
        ttk.Label(status_bar, text="| TARGETS:", font=("Consolas", 9), foreground="#00cc66").pack(side=tk.LEFT, padx=10)
        self.conn_count = ttk.Label(status_bar, text="1", font=("Consolas", 9, "bold"), style="Green.TLabel")
        self.conn_count.pack(side=tk.LEFT, padx=2)
        
        ttk.Label(status_bar, text="| ZOOM:", font=("Consolas", 9), foreground="#00cc66").pack(side=tk.LEFT, padx=10)
        self.zoom_label = ttk.Label(status_bar, text="1.0x", font=("Consolas", 9, "bold"), style="Green.TLabel")
        self.zoom_label.pack(side=tk.LEFT, padx=2)
        
        canvas_frame = ttk.Frame(self.main_frame)
        canvas_frame.pack(fill=tk.BOTH, expand=True)
        
        self.canvas = tk.Canvas(canvas_frame, bg="#050510", highlightthickness=1,
                                 highlightbackground="#002200", cursor="crosshair")
        self.canvas.pack(fill=tk.BOTH, expand=True)
        
        self.canvas.bind("<Configure>", self.on_resize)
        self.canvas.bind("<MouseWheel>", self.on_mousewheel)
        self.canvas.bind("<Button-4>", self.on_mousewheel_linux)
        self.canvas.bind("<Button-5>", self.on_mousewheel_linux)
        self.canvas.bind("<ButtonPress-1>", self.on_drag_start)
        self.canvas.bind("<B1-Motion>", self.on_drag_motion)
        self.canvas.bind("<ButtonRelease-1>", self.on_drag_end)
        self.canvas.bind("<Motion>", self.on_mouse_move)
        
        bottom_frame = ttk.Frame(self.main_frame)
        bottom_frame.pack(fill=tk.X, pady=(4, 0))
        
        term_frame = ttk.Frame(bottom_frame)
        term_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 4))
        
        term_header = ttk.Frame(term_frame)
        term_header.pack(fill=tk.X)
        
        ttk.Label(term_header, text="$ TERMINAL", font=("Consolas", 10, "bold"),
                  foreground="#00ff41").pack(side=tk.LEFT)
        ttk.Label(term_header, text="Command + ENTER", font=("Consolas", 8), foreground="#006600").pack(side=tk.LEFT, padx=10)
        
        btn_frame = ttk.Frame(term_header)
        btn_frame.pack(side=tk.RIGHT)
        ttk.Button(btn_frame, text="CLEAR", width=6, command=self.clear_terminal).pack(side=tk.RIGHT, padx=2)
        
        self.log_count_label = ttk.Label(term_header, text="0 logs", font=("Consolas", 8), foreground="#006600")
        self.log_count_label.pack(side=tk.RIGHT, padx=8)
        
        term_out_frame = ttk.Frame(term_frame)
        term_out_frame.pack(fill=tk.X, pady=(2, 2))
        
        self.terminal = tk.Text(term_out_frame, height=8, bg="#000800", fg="#00FF0D",
                                 font=("Consolas", 9), insertbackground="#00ff41",
                                 relief="sunken", bd=1, highlightbackground="#003300",
                                 padx=5, pady=3)
        self.terminal.pack(fill=tk.X)
        self.terminal.config(state=tk.DISABLED)
        
        input_frame = ttk.Frame(term_frame)
        input_frame.pack(fill=tk.X)
        
        ttk.Label(input_frame, text=">", font=("Consolas", 10, "bold"),
                  foreground="#00FF22").pack(side=tk.LEFT, padx=2)
        
        self.cmd_var = tk.StringVar()
        self.cmd_entry = ttk.Entry(input_frame, textvariable=self.cmd_var, font=("Consolas", 10),
                                    foreground="#000000", background="#001a00")
        self.cmd_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=2)
        self.cmd_entry.bind("<Return>", self.execute_command)
        self.cmd_entry.focus()
        
        ctrl_frame = ttk.Frame(bottom_frame)
        ctrl_frame.pack(side=tk.RIGHT, fill=tk.Y, padx=(4, 0))
        
        ttk.Label(ctrl_frame, text="CONTROLS", font=("Consolas", 9, "bold"),
                  foreground="#00ff41").pack(pady=(0, 4))
        
        ttk.Label(ctrl_frame, text="--- SCAN ---", font=("Consolas", 8), foreground="#006600").pack()
        ttk.Button(ctrl_frame, text="AUTO-SCAN START", command=self.start_auto_scan, width=22).pack(pady=2)
        ttk.Button(ctrl_frame, text="AUTO-SCAN STOP", command=self.stop_auto_scan, width=22).pack(pady=2)

        ttk.Button(ctrl_frame, text="TCP CONNECTIONS", command=self.scan_connections_now, width=22).pack(pady=2)
        ttk.Button(ctrl_frame, text="ALL ENGINES", command=self.scan_all_engines, width=22).pack(pady=2)
        
        ttk.Label(ctrl_frame, text="--- ZOOM ---", font=("Consolas", 8), foreground="#006600").pack(pady=(8, 2))
        ttk.Button(ctrl_frame, text="ZOOM RESET", command=self.reset_zoom, width=22).pack(pady=2)


        self.anim_speed = tk.DoubleVar(value=1.0)
        self.speed_label = ttk.Label(ctrl_frame)

        ttk.Label(ctrl_frame, text="--- SYSTEM ---", font=("Consolas", 8), foreground="#006600").pack(pady=(8, 2))
        kill_btn = tk.Button(ctrl_frame, text="⚠ KILL & RESET", command=self.kill_reset,
                              bg="#1a0000", fg="#ff4444", activebackground="#330000",
                              activeforeground="#ff6666", font=("Consolas", 9, "bold"),
                              relief="raised", bd=2, padx=5, pady=3, cursor="hand2")
        kill_btn.pack(pady=2, fill=tk.X)


    def kill_reset(self):
        self.connections.clear()
        self.seen_ips.clear()
        self.geo_cache.clear()
        self.wlan_devices.clear()
        self.log_entries = 0
        self.animation_phase = 0
        
        self.zoom_level = 1.0
        self.pan_x = 0
        self.pan_y = 0
        self.zoom_label.config(text="1.0x")
        
        self.terminal.config(state=tk.NORMAL)
        self.terminal.delete(1.0, tk.END)
        self.terminal.config(state=tk.DISABLED)
        self.log_count_label.config(text="0 logs")
        
        self.scan_status.config(text="RESET", style="Yellow.TLabel")
        self.wlan_count.config(text="0")
        self.conn_count.config(text="0")
        
        self.own_ip = get_own_ip()
        self.own_geo = get_geo_data(self.own_ip)
        if self.own_geo["status"] == "success":
            self.add_connection(self.own_ip, self.own_geo, is_self=True)
            self.log(f"RESET | Own location: {self.own_ip} | {self.own_geo.get('city','?')}, {self.own_geo.get('country','?')}")
        
        self.draw_world_map()
        self.redraw_connections()
        
        self.log("SYSTEM RESET")
        self.root.after(500, lambda: self.scan_status.config(text="READY", style="Green.TLabel"))


    def execute_command(self, event=None):
        cmd = self.cmd_var.get().strip()
        if not cmd:
            return
        self.cmd_var.set("")
        self.log(f"> {cmd}")
        
        parts = cmd.split()
        command = parts[0].lower()
        args = parts[1:] if len(parts) > 1 else []
        
        if command == "ping":
            host = args[0] if args else "google.com"
            self.log(f"Pinging {host}...")
            threading.Thread(target=self._thread_ping, args=(host,), daemon=True).start()
        
        elif command in ("tracert", "traceroute", "trace"):
            host = args[0] if args else "google.com"
            self.log(f"Traceroute to {host}...")
            threading.Thread(target=self._thread_trace, args=(host,), daemon=True).start()
        
        elif command == "nslookup":
            host = args[0] if args else "google.com"
            self.log(f"DNS Lookup: {host}")
            threading.Thread(target=self._thread_nslookup, args=(host,), daemon=True).start()
        
        elif command == "scan":
            self.scan_wlan_now()
        
        elif command in ("connections", "conn", "netstat"):
            self.scan_connections_now()
        
        elif command == "all":
            self.scan_all_engines()
        
        elif command == "clear":
            self.clear_terminal()
        
        elif command in ("zoom", "z"):
            if args and args[0] == "self":
                self.zoom_to_self()
            elif args and args[0].replace(".","").isdigit():
                z = float(args[0])
                self.zoom_to(z / self.zoom_level)
            else:
                self.log(f"Zoom: {self.zoom_level:.1f}x | Use: zoom self or zoom 5.0")
        
        elif command in ("help", "?"):
            self.log("Commands:")
            self.log("  ping <host>       - Ping + map")
            self.log("  tracert <host>    - Route trace")
            self.log("  nslookup <host>   - DNS lookup")
            self.log("  scan              - Scan WLAN devices")
            self.log("  connections       - TCP connections")
            self.log("  all               - All engines")
            self.log("  zoom self / zoom 5.0")
            self.log("  clear             - Clear terminal")
        
        else:
            if command.count(".") >= 1:
                self.log(f"Trying to ping {command}...")
                threading.Thread(target=self._thread_ping, args=(command,), daemon=True).start()
            else:
                self.log(f"Unknown: {cmd}. Type 'help'")
    
    def _thread_ping(self, host):
        ip = self.engine.ping(host)
        if ip:
            self.root.after(0, lambda: self.log(f"Ping OK: {host} -> {ip}"))
            self.root.after(0, lambda: self.resolve_and_add(ip, "PING"))
            time.sleep(1)
            self.root.after(0, self.scan_connections_now)
        else:
            self.root.after(0, lambda: self.log(f"Ping failed: {host}"))
    
    def _thread_trace(self, host):
        ips = self.engine.traceroute(host)
        if ips:
            self.log(f"Route to {host}:")
            for i, ip in enumerate(ips, 1):
                self.log(f"  Hop {i}: {ip}")
                self.resolve_and_add(ip, "TRACE")
                time.sleep(0.5)
        else:
            self.log(f"Traceroute failed")
    
    def _thread_nslookup(self, host):
        ips = self.engine.nslookup(host)
        if ips:
            self.log(f"DNS for {host}:")
            for ip in ips:
                self.log(f"  {ip}")
                self.resolve_and_add(ip, "DNS")
                time.sleep(0.3)
        else:
            self.log(f"No records for {host}")
    
    def init_world_map(self):
        self.draw_world_map()
    
    def geo_to_canvas(self, lat, lon, w=None, h=None):
        if w is None:
            w = self.canvas.winfo_width()
        if h is None:
            h = self.canvas.winfo_height()
        
        if w < 10 or h < 10:
            return 0, 0
        
        cx, cy = w / 2, h / 2
        
        nx = (lon + 180) / 360
        lat_rad = math.radians(lat)
        merc_y = math.log(math.tan(math.pi/4 + lat_rad/2))
        ny = 0.5 - merc_y / (2 * math.pi)
        
        canvas_w = w * self.zoom_level
        canvas_h = h * self.zoom_level
        
        x = cx - canvas_w/2 + nx * canvas_w + self.pan_x
        y = cy - canvas_h/2 + ny * canvas_h + self.pan_y
        
        return x, y
    
    def draw_world_map(self):
        self.canvas.delete("map")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        if w < 50 or h < 50:
            self.root.after(200, self.draw_world_map)
            return
        
        self.canvas.create_rectangle(0, 0, w, h, fill="#050510", outline="", tags="map")
        
        step = max(1, int(12 / self.zoom_level))
        for i in range(0, 13, max(1, step)):
            x_ratio = i / 12
            gx = (x_ratio - 0.5) * w * self.zoom_level + w/2 + self.pan_x
            self.canvas.create_line(gx, 0, gx, h, fill="#000d1a", width=1, tags="map")
        for i in range(0, 8, max(1, int(8 / self.zoom_level))):
            y_ratio = i / 7
            gy = (y_ratio - 0.5) * h * self.zoom_level + h/2 + self.pan_y
            self.canvas.create_line(0, gy, w, gy, fill="#000d1a", width=1, tags="map")
        
        for feature in self.world_data.get("features", []):
            geometry = feature.get("geometry", {})
            geom_type = geometry.get("type")
            coords = geometry.get("coordinates", [])
            
            if geom_type == "Polygon":
                self._draw_polygon(coords, w, h)
            elif geom_type == "MultiPolygon":
                for polygon in coords:
                    self._draw_polygon(polygon, w, h)
    
    def _draw_polygon(self, coords, w, h):
        for ring in coords:
            points = []
            for lon, lat in ring:
                x, y = self.geo_to_canvas(lat, lon, w, h)
                points.append(x)
                points.append(y)
            if len(points) >= 6:
                xs = [points[i] for i in range(0, len(points), 2)]
                ys = [points[i+1] for i in range(0, len(points), 2)]
                minx, maxx = min(xs), max(xs)
                miny, maxy = min(ys), max(ys)
                
                if maxx > -100 and minx < w + 100 and maxy > -100 and miny < h + 100:
                    self.canvas.create_polygon(points, fill="#0a1a0a", outline="#003311", width=1, tags="map")
                    self.canvas.create_polygon(points, fill="", outline="#004422", width=1, stipple="gray50", tags="map")
    
    def on_resize(self, event):
        self.draw_world_map()
        self.redraw_connections()
    
    def on_mousewheel(self, event):
        mx = self.canvas.canvasx(event.x)
        my = self.canvas.canvasy(event.y)
        
        if event.delta > 0:
            self.zoom_to(1.2, mx, my)
        else:
            self.zoom_to(0.83, mx, my)
    
    def on_mousewheel_linux(self, event):
        mx = self.canvas.canvasx(event.x)
        my = self.canvas.canvasy(event.y)
        
        if event.num == 4:
            self.zoom_to(1.2, mx, my)
        else:
            self.zoom_to(0.83, mx, my)
    
    def zoom_to(self, factor, focus_x=None, focus_y=None):
        if focus_x is None:
            focus_x = self.canvas.winfo_width() / 2
        if focus_y is None:
            focus_y = self.canvas.winfo_height() / 2
        
        old_zoom = self.zoom_level
        new_zoom = max(0.5, min(50.0, old_zoom * factor))
        
        if new_zoom == old_zoom:
            return
        
        rel_x = (focus_x - self.canvas.winfo_width()/2 - self.pan_x) / old_zoom
        rel_y = (focus_y - self.canvas.winfo_height()/2 - self.pan_y) / old_zoom
        
        self.pan_x = focus_x - self.canvas.winfo_width()/2 - rel_x * new_zoom
        self.pan_y = focus_y - self.canvas.winfo_height()/2 - rel_y * new_zoom
        
        self.zoom_level = new_zoom
        self.zoom_label.config(text=f"{self.zoom_level:.1f}x")
        
        self.draw_world_map()
        self.redraw_connections()
    
    def zoom_to_point(self, target_lat, target_lon, target_zoom=8.0):
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        
        self.zoom_level = target_zoom
        
        nx = (target_lon + 180) / 360
        lat_rad = math.radians(target_lat)
        merc_y = math.log(math.tan(math.pi/4 + lat_rad/2))
        ny = 0.5 - merc_y / (2 * math.pi)
        
        cx, cy = w/2, h/2
        canvas_w = w * self.zoom_level
        canvas_h = h * self.zoom_level
        
        self.pan_x = cx - nx * canvas_w
        self.pan_y = cy - ny * canvas_h
        
        self.zoom_label.config(text=f"{self.zoom_level:.1f}x")
        self.draw_world_map()
        self.redraw_connections()
    
    def reset_zoom(self):
        self.zoom_level = 1.0
        self.pan_x = 0
        self.pan_y = 0
        self.zoom_label.config(text="1.0x")
        self.draw_world_map()
        self.redraw_connections()
    
    def zoom_to_self(self):
        if self.own_geo["status"] == "success":
            self.zoom_to_point(self.own_geo["lat"], self.own_geo["lon"], 6.0)
            self.log(f"Zoom to own location: {self.own_geo.get('city','?')}")
    
    def on_drag_start(self, event):
        self.drag_start_x = event.x
        self.drag_start_y = event.y
        self.drag_pan_x = self.pan_x
        self.drag_pan_y = self.pan_y
        self.canvas.config(cursor="fleur")
    
    def on_drag_motion(self, event):
        if self.drag_start_x is not None:
            dx = event.x - self.drag_start_x
            dy = event.y - self.drag_start_y
            self.pan_x = self.drag_pan_x + dx
            self.pan_y = self.drag_pan_y + dy
            self.draw_world_map()
            self.redraw_connections()
    
    def on_drag_end(self, event):
        self.drag_start_x = None
        self.drag_start_y = None
        self.canvas.config(cursor="crosshair")
    
    def on_mouse_move(self, event):
        mx, my = event.x, event.y
        
        found = None
        for conn in self.connections:
            lat, lon = conn["coords"]
            x, y = self.geo_to_canvas(lat, lon)
            dist = math.sqrt((x - mx)**2 + (y - my)**2)
            if dist < 25:
                found = conn
                break
        
        if found != self.hovered_connection:
            self.hide_tooltip()
            self.hovered_connection = found
            if found:
                self.tooltip_timer = self.root.after(500, self.show_tooltip, found)
    
    def show_tooltip(self, conn):
        if not conn:
            return
        
        geo = conn["geo"]
        lat, lon = conn["coords"]
        canvas_x, canvas_y = self.geo_to_canvas(lat, lon)
        
        x = self.canvas.winfo_rootx() + int(canvas_x) + 20
        y = self.canvas.winfo_rooty() + int(canvas_y) - 10
        
        is_self = conn["is_self"]
        cc = geo.get("countryCode", "??")
        
        if is_self:
            title = "📍 OWN LOCATION"
        else:
            title = f"🌐 {geo.get('country', '???')} ({cc})"
        
        info_lines = [
            f"IP: {conn['ip']}",
            f"City: {geo.get('city', '???')}",
            f"Region: {geo.get('regionName', '???')}",
            f"Country: {geo.get('country', '???')}",
            f"ISP: {geo.get('isp', '???')}",
            f"Org: {geo.get('org', '???')}",
            f"AS: {geo.get('as', '???')}",
            f"Coordinates: {geo.get('lat', '?')}, {geo.get('lon', '?')}",
            f"Captured: {conn['time']} via {conn['source']}",
        ]
        
        if not is_self:
            info_lines.append(f"")
            info_lines.append(f"🖱 Click = Zoom to this IP")
        
        tooltip_text = title + "\n" + "─" * 30 + "\n" + "\n".join(info_lines)
        
        self.tooltip_window = tk.Toplevel(self.root)
        self.tooltip_window.wm_overrideredirect(True)
        self.tooltip_window.wm_geometry(f"+{x}+{y}")
        self.tooltip_window.configure(bg="#001a00")
        self.tooltip_window.attributes("-topmost", True)
        
        frame = tk.Frame(self.tooltip_window, bg="#001a00", highlightbackground="#00ff41", highlightthickness=1)
        frame.pack()
        
        label = tk.Label(frame, text=tooltip_text, justify=tk.LEFT,
                          bg="#000800", fg="#00ff41", font=("Consolas", 9),
                          padx=10, pady=8)
        label.pack()
        
        if not is_self:
            label.bind("<Button-1>", lambda e, c=conn: self.on_tooltip_click(c))
            label.config(cursor="hand2")
        
        self.tooltip_active = True
    
    def hide_tooltip(self):
        if self.tooltip_timer:
            self.root.after_cancel(self.tooltip_timer)
            self.tooltip_timer = None
        if self.tooltip_window:
            self.tooltip_window.destroy()
            self.tooltip_window = None
        self.tooltip_active = False
    
    def on_tooltip_click(self, conn):
        self.hide_tooltip()
        lat, lon = conn["coords"]
        self.zoom_to_point(lat, lon, 8.0)
        self.log(f"🔍 Zoom to {conn['ip']} ({conn['geo'].get('city','?')})")
    
    def add_connection(self, ip, geo, is_self=False, source=""):
        for c in self.connections:
            if c["ip"] == ip:
                return
        
        conn = {
            "ip": ip,
            "geo": geo,
            "coords": (geo.get("lat", 0), geo.get("lon", 0)),
            "time": datetime.now().strftime("%H:%M:%S"),
            "is_self": is_self,
            "pulse": random.uniform(0, 6.28),
            "source": source,
        }
        
        self.connections.append(conn)
        self.seen_ips.add(ip)
        self.geo_cache[ip] = geo
        
        if not is_self:
            self.log(f"CONNECTED | {ip} | {geo.get('city','?')}, {geo.get('country','?')} | via {source}")
        
        self.redraw_connections()
        self.update_stats()
    
    def redraw_connections(self):
        self.canvas.delete("connections")
        w = self.canvas.winfo_width()
        h = self.canvas.winfo_height()
        if w < 10 or h < 10:
            return
        
        phase = self.animation_phase * self.anim_speed.get()
        
        for conn in self.connections:
            lat, lon = conn["coords"]
            x, y = self.geo_to_canvas(lat, lon, w, h)
            
            if x < -50 or x > w + 50 or y < -50 or y > h + 50:
                continue
            
            if conn["is_self"]:
                pulse = math.sin(phase * 0.08)
                r1 = 8 + 4 * pulse
                r2 = 14 + 6 * pulse
                r3 = 25 + 10 * abs(pulse)
                
                self.canvas.create_oval(x-r3, y-r3, x+r3, y+r3, fill="", outline="#00ff41",
                                         width=1, stipple="gray25", tags="connections")
                self.canvas.create_oval(x-r2, y-r2, x+r2, y+r2, fill="", outline="#00cc33",
                                         width=2, tags="connections")
                self.canvas.create_oval(x-r1, y-r1, x+r1, y+r1, fill="#00ff41", outline="#ffffff",
                                         width=1, tags="connections")
                
                if self.zoom_level < 5:
                    loc = f"{self.own_geo.get('city','?')}, {self.own_geo.get('country','?')}"
                    self.canvas.create_text(x, y-r3-8, text=f"{loc} [{self.own_ip}]",
                                             fill="#00ff55", font=("Consolas", 7, "bold"), tags="connections")
                
                for i, device_ip in enumerate(self.wlan_devices[:8]):
                    if device_ip != self.own_ip_local:
                        angle = (i / 8) * 2 * math.pi + phase * 0.02
                        dist = 45 + 15 * math.sin(phase * 0.05 + i)
                        gx = x + math.cos(angle) * dist
                        gy = y + math.sin(angle) * dist
                        
                        
            else:
                cc = conn["geo"].get("countryCode", "??")
                color = self._country_color(cc)
                
                if self.own_geo["status"] == "success" and self.zoom_level < 10:
                    olat, olon = self.own_geo["lat"], self.own_geo["lon"]
                    ox, oy = self.geo_to_canvas(olat, olon, w, h)
                    
                    if -100 < ox < w + 100 and -100 < oy < h + 100:
                        self.canvas.create_line(ox+1, oy+1, x+1, y+1, fill="#001100", width=1, tags="connections")
                        self.canvas.create_line(ox, oy, x, y, fill=color, width=1, dash=(4, 3), tags="connections")
                        
                        progress = ((phase + conn["pulse"]) % 60) / 60
                        px = ox + (x - ox) * progress
                        py = oy + (y - oy) * progress
                        
                        self.canvas.create_oval(px-3, py-3, px+3, py+3, fill=color, outline="#ffffff",
                                                 width=1, stipple="gray50", tags="connections")
                        self.canvas.create_oval(px-1, py-1, px+1, py+1, fill="#ffffff", outline="", tags="connections")
                
                p = math.sin(phase * 0.1 + conn["pulse"])
                r = 4 + 2 * abs(p)
                glow_r = 12 + 4 * abs(p)
                
                self.canvas.create_oval(x-glow_r, y-glow_r, x+glow_r, y+glow_r, fill="", outline=color,
                                         width=1, stipple="gray25", tags="connections")
                self.canvas.create_oval(x-r, y-r, x+r, y+r, fill=color, outline="#ffffff",
                                         width=1, tags="connections")
                
                if self.zoom_level < 8:
                    self.canvas.create_text(x, y-glow_r-4, text=conn["ip"], fill=color,
                                             font=("Consolas", 6), tags="connections")
                if self.zoom_level < 4 and self.zoom_level >= 1:
                    city = conn["geo"].get("city", "")
                    country = conn["geo"].get("country", "")
                    if city and country:
                        self.canvas.create_text(x, y+glow_r+6, text=f"{city}, {country}",
                                                 fill="#006600", font=("Consolas", 5), tags="connections")
    
    def _country_color(self, code):
        colors = {
            "US": "#ff4444", "RU": "#ff6600", "CN": "#ffcc00",
            "DE": "#33ff33", "GB": "#3366ff", "FR": "#6633ff",
            "JP": "#ff33cc", "BR": "#33cc66", "IN": "#ff9933",
            "KR": "#33ffff", "AU": "#cc6633", "CA": "#ff3333",
            "ZA": "#66ff33", "EG": "#cc9933", "MX": "#33ccff",
        }
        return colors.get(code, f"#{hash(code) % 0xffffff:06x}")
    
    def scan_wlan_now(self):
        self.scan_status.config(text="SCANNING...", style="Yellow.TLabel")
        def do_scan():
            devices = self.engine.scan_arp()
            self.wlan_devices = [ip for ip in devices if ip != self.own_ip_local]
            self.root.after(0, lambda: self.wlan_count.config(text=str(len(self.wlan_devices))))
            self.root.after(0, lambda: self.scan_status.config(text="READY", style="Green.TLabel"))
            self.root.after(0, lambda: self.redraw_connections())
            self.root.after(0, lambda: self.log(f"WLAN: {len(self.wlan_devices)} devices"))
        threading.Thread(target=do_scan, daemon=True).start()
    
    def scan_connections_now(self):
        def do_scan():
            ips = self.engine.scan_netstat() + self.engine.scan_powershell()
            ips = list(set(ips))
            for ip in ips:
                if ip not in self.seen_ips and ip != self.own_ip:
                    self.root.after(0, lambda ip=ip: self.resolve_and_add(ip, "TCP"))
                    time.sleep(0.1)
        threading.Thread(target=do_scan, daemon=True).start()
    
    def scan_all_engines(self):
        self.log("Starting all engines...")
        self.scan_wlan_now()
        time.sleep(0.5)
        self.scan_connections_now()
    
    def resolve_and_add(self, ip, source):
        if ip in self.geo_cache:
            geo = self.geo_cache[ip]
            if geo["status"] == "success":
                self.add_connection(ip, geo, source=source)
                return
        geo = get_geo_data(ip)
        if geo["status"] == "success":
            self.geo_cache[ip] = geo
            self.add_connection(ip, geo, source=source)
        else:
            self.seen_ips.add(ip)
    
    def start_auto_scan(self):
        if self.auto_scan_active:
            return
        self.auto_scan_active = True
        self.scan_status.config(text="AUTO-SCAN", style="Green.TLabel")
        self.log("Auto-scan started")
        self.auto_scan_thread = threading.Thread(target=self._auto_scan_loop, daemon=True)
        self.auto_scan_thread.start()
    
    def stop_auto_scan(self):
        self.auto_scan_active = False
        self.scan_status.config(text="READY", style="Green.TLabel")
        self.log("Auto-scan stopped")
    
    def _auto_scan_loop(self):
        while self.auto_scan_active:
            self.root.after(0, self.scan_wlan_now)
            self.root.after(0, self.scan_connections_now)
            time.sleep(10)
    
    def start_auto_updates(self):
        self.update_clock()
        self.animate()
    
    def update_clock(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.clock_label.config(text=f"{now}")
        if self.own_geo["status"] == "success":
            loc_text = f"{self.own_geo.get('city','?')}, {self.own_geo.get('country','?')}"
            self.status_label.config(text=f"IP: {self.own_ip} | {loc_text}")
        self.root.after(1000, self.update_clock)
    
    def animate(self):
        self.animation_phase += 1
        self.redraw_connections()
        self.speed_label.config(text=f"{self.anim_speed.get():.1f}x")
        self.root.after(50, self.animate)
    
    def update_stats(self):
        active = [c for c in self.connections if not c["is_self"]]
        self.conn_count.config(text=str(len(active)))
    
    def log(self, msg):
        timestamp = datetime.now().strftime("%H:%M:%S")
        self.terminal.config(state=tk.NORMAL)
        self.terminal.insert(tk.END, f"[{timestamp}] {msg}\n")
        self.terminal.see(tk.END)
        self.terminal.config(state=tk.DISABLED)
        self.log_entries += 1
        self.log_count_label.config(text=f"{self.log_entries} logs")
    
    def clear_terminal(self):
        self.terminal.config(state=tk.NORMAL)
        self.terminal.delete(1.0, tk.END)
        self.terminal.config(state=tk.DISABLED)
        self.log_entries = 0
        self.log_count_label.config(text="0 logs")


class SplashScreen:
    def __init__(self, root, on_complete):
        self.root = root
        self.on_complete = on_complete
        self.root.overrideredirect(True)
        
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        w, h = 600, 350
        x = (sw - w) // 2
        y = (sh - h) // 2
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.configure(bg="#000000")
        self.root.attributes("-topmost", True)
        
        self.canvas = tk.Canvas(self.root, width=w, height=h, bg="#000000",
                                 highlightthickness=0)
        self.canvas.pack(fill=tk.BOTH, expand=True)
        
        self.ascii_lines = [
            "███╗   ██╗███████╗████████╗██████╗  █████╗ ",
            "████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔══██╗",
            "██╔██╗ ██║█████╗     ██║   ██████╔╝███████║",
            "██║╚██╗██║██╔══╝     ██║   ██╔══██╗██╔══██║",
            "██║ ╚████║███████╗   ██║   ██║  ██║██║  ██║",
            "╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝",
        ]
        
        self.subtitle = "v1.0 - WLAN SCANNER + WORLD MAP"
        self.credit = "yusuf.dzi"
        self.loading_text = "LOADING"
        
        self.text_ids = []
        self.loading_id = None
        self.credit_id = None
        self.subtitle_id = None
        self.loading_dots = 0
        self.fade_step = 0
        self.max_fade = 25
        self.state = "fade_in"
        self._loading_count = 0
        
        self.draw_static()
        self.animate_fade_in()
    
    def draw_static(self):
        cw = int(self.canvas.cget("width"))
        start_y = 45
        
        for i, line in enumerate(self.ascii_lines):
            tid = self.canvas.create_text(
                cw//2, start_y + i * 28,
                text=line, fill="#00ff41",
                font=("Consolas", 18, "bold"),
                anchor=tk.CENTER, state=tk.HIDDEN
            )
            self.text_ids.append(tid)
        
        self.subtitle_id = self.canvas.create_text(
            cw//2, start_y + len(self.ascii_lines) * 28 + 15,
            text=self.subtitle, fill="#00aa33",
            font=("Consolas", 10), anchor=tk.CENTER, state=tk.HIDDEN
        )
        
        self.credit_id = self.canvas.create_text(
            cw//2, 320, text=self.credit, fill="#005500",
            font=("Consolas", 8, "italic"), anchor=tk.CENTER, state=tk.HIDDEN
        )
        
        self.loading_id = self.canvas.create_text(
            cw//2, 280, text=self.loading_text, fill="#00cc44",
            font=("Consolas", 11, "bold"), anchor=tk.CENTER, state=tk.HIDDEN
        )
    
    def animate_fade_in(self):
        if self.fade_step <= self.max_fade:
            alpha = min(1.0, self.fade_step / self.max_fade)
            if alpha >= 0.05:
                green = format(int(0xff * alpha), "02x")
                green2 = format(int(0xaa * alpha), "02x")
                for tid in self.text_ids:
                    self.canvas.itemconfig(tid, state=tk.NORMAL, fill=f"#00{green}41")
                self.canvas.itemconfig(self.subtitle_id, state=tk.NORMAL, fill=f"#00{green2}33")
                self.canvas.itemconfig(self.credit_id, state=tk.NORMAL)
            self.fade_step += 1
            self.root.after(40, self.animate_fade_in)
        else:
            for tid in self.text_ids:
                self.canvas.itemconfig(tid, state=tk.NORMAL, fill="#00ff41")
            self.canvas.itemconfig(self.subtitle_id, state=tk.NORMAL, fill="#00aa33")
            self.canvas.itemconfig(self.credit_id, state=tk.NORMAL, fill="#005500")
            self.root.after(2000, self.start_loading_phase)
    
    def start_loading_phase(self):
        self.state = "loading"
        self.canvas.itemconfig(self.loading_id, state=tk.NORMAL)
        self.animate_loading()
    
    def animate_loading(self):
        self.loading_dots = (self.loading_dots + 1) % 4
        dots = "." * self.loading_dots
        self.canvas.itemconfig(self.loading_id, text=f"{self.loading_text}{dots}")
        
        pulse = abs(math.sin(self.loading_dots * 0.5)) * 0.5 + 0.5
        green = format(int(0xcc * pulse + 0x44 * (1-pulse)), "02x")
        self.canvas.itemconfig(self.loading_id, fill=f"#00{green}44")
        
        self._loading_count += 1
        if self._loading_count < 30:
            self.root.after(100, self.animate_loading)
        else:
            self.finish_splash()
    
    def finish_splash(self):
        self.state = "fade_out"
        self.fade_out_step = 0
        self.animate_fade_out()
    
    def animate_fade_out(self):
        if self.fade_out_step <= 12:
            alpha = max(0, 1.0 - self.fade_out_step / 12)
            if alpha >= 0.1:
                green = format(int(0xff * alpha), "02x")
                for tid in self.text_ids:
                    self.canvas.itemconfig(tid, fill=f"#00{green}41")
                green2 = format(int(0xaa * alpha), "02x")
                self.canvas.itemconfig(self.subtitle_id, fill=f"#00{green2}33")
            else:
                for tid in self.text_ids:
                    self.canvas.itemconfig(tid, state=tk.HIDDEN)
                self.canvas.itemconfig(self.subtitle_id, state=tk.HIDDEN)
                self.canvas.itemconfig(self.credit_id, state=tk.HIDDEN)
                self.canvas.itemconfig(self.loading_id, state=tk.HIDDEN)
            
            self.fade_out_step += 1
            self.root.after(40, self.animate_fade_out)
        else:
            self.root.overrideredirect(False)
            self.root.attributes("-topmost", False)
            self.root.destroy()
            self.on_complete()


if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════╗
║   NETRA v1.0 - yusuf.dzi                         ║
╚══════════════════════════════════════════════════╝
    """)
    
    splash_root = tk.Tk()
    
    def boot_main():
        root = tk.Tk()
        app = HackerMapApp(root)
        root.mainloop()
    
    splash = SplashScreen(splash_root, boot_main)
    splash_root.mainloop()