

from __future__ import annotations
from .constants import C, VERSION, color

# ═══════════════════════════════════════════════════════════════
#  BANNER
# ═══════════════════════════════════════════════════════════════

def banner():
    print(color(r"""
  ██████╗ ████████╗██████╗  █████╗ ██████╗ 
 ██╔═══██╗╚══██╔══╝██╔══██╗██╔══██╗██╔══██╗
 ██║   ██║   ██║   ██████╔╝███████║██████╔╝
 ██║   ██║   ██║   ██╔══██╗██╔══██║██╔═══╝ 
 ╚██████╔╝   ██║   ██║  ██║██║  ██║██║     
  ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝
""", C.CYAN))
    print(color(f"        Advanced Defensive Network Honeypot  {VERSION}", C.MAGENTA))
    print(color("        SSH · HTTP · FTP · Telnet · SMTP · MySQL · Redis · RDP · DNS", C.WHITE))
    print()
    print(color("  Developer : ", C.DIM) + color("khaled.s.haddad", C.CYAN) +
          color("   |   Website : ", C.DIM) + color("owlsec.org", C.CYAN))
    print(color("─" * 78, C.CYAN))
    print()
