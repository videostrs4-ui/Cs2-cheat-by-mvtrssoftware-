# MvtrsSoftware CS2 Cheat
# External ESP — Python 3.11
# Reads CS2 process memory via ReadProcessMemory (no injection)
# Offsets: live fetch from a2x/cs2-dumper, hardcoded fallback on miss
# Overlay: pygame transparent window, 60fps ESP loop
# Exit: press END

import ctypes
import ctypes.wintypes
import struct
import re
import urllib.request
import time
from typing import Optional
from dataclasses import dataclass

# ─────────────────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────────────────

BANNER = r"""
  __  __       _              ____         __ _
 |  \/  |_   _| |_ _ __ ___ / ___|  ___  / _| |___      ____ _ _ __ ___
 | |\/| \ \ / / __| '__/ __| \___ \ / _ \| |_| __\ \ /\ / / _` | '__/ _ \
 | |  | |\ V /| |_| |  \__ \  ___) | (_) |  _| |_ \ V  V / (_| | | |  __/
 |_|  |_| \_/  \__|_|  |___/ |____/ \___/|_|  \__| \_/\_/ \__,_|_|  \___|

         MvtrsSoftware CS2 Cheat  |  External ESP  |  Python 3.11
"""

# ─────────────────────────────────────────────────────────
# OFFSET FETCHER
# ─────────────────────────────────────────────────────────

DUMPER_URL = (
    "https://raw.githubusercontent.com/a2x/cs2-dumper/main/output/offsets.hpp"
)

FALLBACKS: dict[str, int] = {
    "dwEntityList":               0x24E6590,
    "dwLocalPlayerController":    0x231F700,
    "dwLocalPlayerPawn":          0x2340698,
    "dwViewMatrix":               0x2345B30,
    "dwViewAngles":               0x23558B8,
    "dwGlowManager":              0x233CF50,
    "dwGameRules":                0x2340158,
    "dwGlobalVars":               0x20606D0,
    "dwCSGOInput":                0x2355230,
    "dwNetworkGameClient":        0x90A1A0,
    "dwWindowWidth":              0x90E5C0,
    "dwWindowHeight":             0x90E5C4,
}

_OFFSET_RE = re.compile(
    r"constexpr\s+std::ptrdiff_t\s+(\w+)\s*=\s*(0x[0-9A-Fa-f]+)\s*;"
)


def fetch_offsets() -> dict[str, int]:
    try:
        with urllib.request.urlopen(DUMPER_URL, timeout=5) as r:
            src = r.read().decode()
        live = {n: int(v, 16) for n, v in _OFFSET_RE.findall(src)}
        merged = {**FALLBACKS, **live}
        print(f"[Offsets] Live — {len(live)} entries loaded")
        return merged
    except Exception as e:
        print(f"[Offsets] Fetch failed ({e}) — fallbacks active")
        return dict(FALLBACKS)


# ─────────────────────────────────────────────────────────
# SCHEMA OFFSETS  (build 14173 — a2x/cs2-dumper 2026-08-04)
# ─────────────────────────────────────────────────────────

class S:
    # C_BaseEntity
    m_iHealth           = 0x33C
    m_teamNum           = 0x3CB
    m_lifeState         = 0x338

    # Controller → pawn handle
    m_hPlayerPawn       = 0x7BC
    m_iszPlayerName     = 0x610

    # CGameSceneNode
    m_pGameSceneNode    = 0x310
    m_vecAbsOrigin      = 0x10C   # on scene node

    # Skeleton / bone matrix
    m_pSkeletonInstance = 0x160   # on scene node
    m_pBoneArray        = 0x80    # on skeleton instance


TEAM_CT = 3
TEAM_T  = 2

# Bone indices
class Bone:
    HEAD  = 6
    NECK  = 5
    CHEST = 3
    PELVIS = 0


# ─────────────────────────────────────────────────────────
# WIN32 MEMORY
# ─────────────────────────────────────────────────────────

kernel32 = ctypes.windll.kernel32
psapi    = ctypes.windll.psapi

PROCESS_VM_READ    = 0x0010
PROCESS_QUERY_INFO = 0x0400
TH32CS_SNAPPROCESS = 0x00000002
PSAPI_ENUM_ALL     = 0x00000003


class _PROCESSENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize",              ctypes.wintypes.DWORD),
        ("cntUsage",            ctypes.wintypes.DWORD),
        ("th32ProcessID",       ctypes.wintypes.DWORD),
        ("th32DefaultHeapID",   ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID",        ctypes.wintypes.DWORD),
        ("cntThreads",          ctypes.wintypes.DWORD),
        ("th32ParentProcessID", ctypes.wintypes.DWORD),
        ("pcPriClassBase",      ctypes.c_long),
        ("dwFlags",             ctypes.wintypes.DWORD),
        ("szExeFile",           ctypes.c_char * 260),
    ]


def get_pid(name: str) -> int:
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == ctypes.wintypes.HANDLE(-1).value:
        raise RuntimeError("CreateToolhelp32Snapshot failed")
    e = _PROCESSENTRY32()
    e.dwSize = ctypes.sizeof(_PROCESSENTRY32)
    try:
        if not kernel32.Process32First(snap, ctypes.byref(e)):
            raise RuntimeError("Process32First failed")
        while True:
            if e.szExeFile.decode(errors="ignore") == name:
                return e.th32ProcessID
            if not kernel32.Process32Next(snap, ctypes.byref(e)):
                break
    finally:
        kernel32.CloseHandle(snap)
    raise ProcessLookupError(f"'{name}' not running")


def open_process(pid: int) -> int:
    h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFO, False, pid)
    if not h:
        raise PermissionError("OpenProcess failed — run as Administrator")
    return h


def _rpm(handle: int, addr: int, fmt: str) -> tuple:
    size = struct.calcsize(fmt)
    buf  = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    ok   = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(read)
    )
    if not ok or read.value != size:
        raise OSError(f"RPM fail @ 0x{addr:X}")
    return struct.unpack(fmt, buf.raw)


def ri(h, a):  return _rpm(h, a, "<i")[0]
def ru(h, a):  return _rpm(h, a, "<I")[0]
def rp(h, a):  return _rpm(h, a, "<Q")[0]   # 64-bit pointer
def rf(h, a):  return _rpm(h, a, "<f")[0]
def rv3(h, a): return _rpm(h, a, "<fff")     # vec3
def sp(h, a):                                 # safe pointer
    try: return rp(h, a)
    except OSError: return 0


def get_module_base(pid: int, dll: str) -> int:
    h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFO, False, pid)
    if not h:
        raise PermissionError("OpenProcess for module enum failed")
    arr = (ctypes.wintypes.HMODULE * 1024)()
    cb  = ctypes.wintypes.DWORD()
    try:
        if not psapi.EnumProcessModulesEx(
            h, arr, ctypes.sizeof(arr), ctypes.byref(cb), PSAPI_ENUM_ALL
        ):
            raise RuntimeError("EnumProcessModulesEx failed")
        count  = cb.value // ctypes.sizeof(ctypes.wintypes.HMODULE)
        nbuf   = ctypes.create_string_buffer(260)
        for i in range(count):
            psapi.GetModuleBaseNameA(h, arr[i], nbuf, 260)
            if nbuf.value.decode(errors="ignore").lower() == dll.lower():
                return arr[i]
    finally:
        kernel32.CloseHandle(h)
    raise ModuleNotFoundError(f"'{dll}' not in process")


# ─────────────────────────────────────────────────────────
# ENTITY READER
# ─────────────────────────────────────────────────────────

MAX_PLAYERS = 64


@dataclass
class Player:
    index:    int
    pawn:     int
    health:   int
    team:     int
    name:     str
    origin:   tuple[float, float, float]
    is_alive: bool
    is_local: bool


def _resolve_pawn(handle: int, entity_list: int, pawn_handle: int) -> int:
    idx   = pawn_handle & 0x7FFF
    chunk = idx >> 9
    entry = idx & 0x1FF
    chunk_ptr = sp(handle, entity_list + chunk * 0x10)
    if not chunk_ptr:
        return 0
    return sp(handle, chunk_ptr + entry * 0x78)


def read_player(
    handle:      int,
    entity_list: int,
    index:       int,
    local_pawn:  int,
) -> Optional[Player]:
    try:
        # Controller
        chunk_ptr = sp(handle, entity_list + (index >> 9) * 0x10)
        if not chunk_ptr:
            return None
        ctrl = sp(handle, chunk_ptr + (index & 0x1FF) * 0x78)
        if not ctrl:
            return None

        # Pawn
        pawn_handle = sp(handle, ctrl + S.m_hPlayerPawn)
        if not pawn_handle:
            return None
        pawn = _resolve_pawn(handle, entity_list, pawn_handle)
        if not pawn:
            return None

        health   = ri(handle, pawn + S.m_iHealth)
        team     = ri(handle, pawn + S.m_teamNum)
        is_alive = 0 < health <= 100

        scene_node = sp(handle, pawn + S.m_pGameSceneNode)
        origin     = rv3(handle, scene_node + S.m_vecAbsOrigin) if scene_node else (0., 0., 0.)

        nbuf = ctypes.create_string_buffer(128)
        kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(ctrl + S.m_iszPlayerName),
            nbuf, 128, None
        )
        name = nbuf.value.decode(errors="ignore") or f"Player_{index}"

        return Player(
            index=index, pawn=pawn, health=health, team=team,
            name=name, origin=origin, is_alive=is_alive,
            is_local=(pawn == local_pawn),
        )
    except OSError:
        return None


# ─────────────────────────────────────────────────────────
# WORLD → SCREEN
# ─────────────────────────────────────────────────────────

def read_view_matrix(handle: int, client_base: int, off: dict) -> list[float]:
    return list(_rpm(handle, client_base + off["dwViewMatrix"], "<16f"))


def w2s(
    m:  list[float],
    pos: tuple[float, float, float],
    sw: int, sh: int,
) -> Optional[tuple[int, int]]:
    x, y, z = pos
    cw = m[12]*x + m[13]*y + m[14]*z + m[15]
    if cw < 0.001:
        return None
    cx = m[0]*x  + m[1]*y  + m[2]*z  + m[3]
    cy = m[4]*x  + m[5]*y  + m[6]*z  + m[7]
    return (
        int((cx / cw + 1.0) * 0.5 * sw),
        int((1.0 - cy / cw) * 0.5 * sh),
    )


# ─────────────────────────────────────────────────────────
# OVERLAY
# ─────────────────────────────────────────────────────────

SW, SH = 1920, 1080

# Colors
C_CT      = (100, 180, 255)
C_T       = (255,  80,  80)
C_LOCAL   = (255, 220,   0)
C_HP_BAR  = ( 50, 210,  50)
C_HP_LOW  = (210,  50,  50)
C_OUTLINE = (  0,   0,   0)
C_WHITE   = (255, 255, 255)
C_GRAY    = (140, 140, 140)
C_HEADER  = ( 30,  30,  30)


def _hp_color(hp: int) -> tuple[int, int, int]:
    # Green → yellow → red as HP drops
    t = hp / 100.0
    r = int((1.0 - t) * 255)
    g = int(t * 210)
    return (r, g, 50)


def draw_player(
    surface,
    sx: int, sy: int,
    player: Player,
    font_sm,
    font_name,
):
    import pygame

    if not player.is_alive:
        return

    color = C_LOCAL if player.is_local else (C_CT if player.team == TEAM_CT else C_T)

    # Box dims — flat; depth-based scaling would need distance calc
    bw, bh = 52, 86
    bx = sx - bw // 2
    by = sy - bh

    # Outer shadow
    pygame.draw.rect(surface, C_OUTLINE, (bx - 2, by - 2, bw + 4, bh + 4), 1)
    # Main box
    pygame.draw.rect(surface, color,     (bx, by, bw, bh), 1)
    # Corner ticks
    tick = 8
    for dx, dy in [(0, 0), (bw, 0), (0, bh), (bw, bh)]:
        pygame.draw.line(surface, color, (bx + dx, by + dy), (bx + dx + (tick if dx == 0 else -tick), by + dy), 2)
        pygame.draw.line(surface, color, (bx + dx, by + dy), (bx + dx, by + dy + (tick if dy == 0 else -tick)), 2)

    # Health bar — left side
    bar_h    = int(bh * (player.health / 100))
    bar_x    = bx - 7
    hp_color = _hp_color(player.health)
    pygame.draw.rect(surface, (20, 20, 20),  (bar_x, by,               4, bh))
    pygame.draw.rect(surface, hp_color,      (bar_x, by + bh - bar_h,  4, bar_h))

    # HP number below bar
    hp_txt = font_sm.render(str(player.health), True, hp_color)
    surface.blit(hp_txt, (bar_x - 2, by + bh + 2))

    # Name tag above box
    name_surf = font_name.render(player.name, True, color)
    name_x    = sx - name_surf.get_width() // 2
    surface.blit(name_surf, (name_x, by - 16))

    # Team label inside box — top
    team_str  = "CT" if player.team == TEAM_CT else "T "
    team_surf = font_sm.render(team_str, True, C_WHITE)
    surface.blit(team_surf, (bx + 3, by + 3))


def draw_header(surface, font_hdr, player_count: int, fps: float):
    import pygame
    line = f"  MvtrsSoftware CS2  |  Players: {player_count}  |  {fps:.0f} FPS  |  END to exit"
    bg   = pygame.Surface((len(line) * 7 + 20, 20), pygame.SRCALPHA)
    bg.fill((10, 10, 10, 160))
    surface.blit(bg, (0, 0))
    hdr = font_hdr.render(line, True, (200, 200, 200))
    surface.blit(hdr, (10, 3))


def run_overlay(handle: int, client_base: int, off: dict):
    import pygame

    pygame.init()
    screen  = pygame.display.set_mode((SW, SH), pygame.NOFRAME | pygame.SRCALPHA)
    pygame.display.set_caption("MvtrsSoftware CS2")

    font_name = pygame.font.SysFont("consolas", 12, bold=True)
    font_sm   = pygame.font.SysFont("consolas", 11)
    font_hdr  = pygame.font.SysFont("consolas", 12)

    elist_ptr  = client_base + off["dwEntityList"]
    lp_ptr     = client_base + off["dwLocalPlayerPawn"]

    clock      = pygame.time.Clock()
    frame_time = 0.0

    print("[MvtrsSoftware] Overlay running — END to exit")

    while True:
        dt_start = time.perf_counter()

        for event in pygame.event.get():
            if event.type == pygame.QUIT:
                pygame.quit(); return
            if event.type == pygame.KEYDOWN and event.key == pygame.K_END:
                pygame.quit(); return

        screen.fill((0, 0, 0, 0))

        visible = 0
        try:
            local_pawn = sp(handle, lp_ptr)
            vm         = read_view_matrix(handle, client_base, off)

            for i in range(1, MAX_PLAYERS):
                p = read_player(handle, elist_ptr, i, local_pawn)
                if p is None or p.is_local or not p.is_alive:
                    continue
                pos = w2s(vm, p.origin, SW, SH)
                if pos is None:
                    continue
                draw_player(screen, pos[0], pos[1], p, font_sm, font_name)
                visible += 1

        except OSError:
            pass

        fps = 1.0 / max(frame_time, 1e-6)
        draw_header(screen, font_hdr, visible, fps)
        pygame.display.flip()

        frame_time = time.perf_counter() - dt_start
        clock.tick(60)


# ─────────────────────────────────────────────────────────
# ENTRY
# ─────────────────────────────────────────────────────────

def main():
    print(BANNER)
    print("[MvtrsSoftware] Fetching offsets...")
    off = fetch_offsets()

    print("[MvtrsSoftware] Waiting for cs2.exe...")
    pid = None
    while pid is None:
        try:
            pid = get_pid("cs2.exe")
        except ProcessLookupError:
            time.sleep(2)
    print(f"[MvtrsSoftware] cs2.exe found — PID {pid}")

    handle = open_process(pid)
    print(f"[MvtrsSoftware] Handle: 0x{handle:X}")

    client_base = get_module_base(pid, "client.dll")
    print(f"[MvtrsSoftware] client.dll @ 0x{client_base:X}")

    try:
        import pygame
    except ImportError:
        print("[MvtrsSoftware] Missing dependency — run: pip install pygame")
        return

    run_overlay(handle, client_base, off)
    kernel32.CloseHandle(handle)
    print("[MvtrsSoftware] Exited clean")


if __name__ == "__main__":
    main()
