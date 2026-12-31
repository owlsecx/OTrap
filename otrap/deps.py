

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ================================================================
#  Tool      : OTrap — Advanced Defensive Network Honeypot
#  Category  : ODefense / Deception / Threat Intelligence
#  Purpose   : Emulate SSH · HTTP · FTP · Telnet · SMTP · MySQL
#              Redis · RDP · DNS to detect, score, and store
#              attacker activity with flexible storage backends
#  Developer : khaled.s.haddad
#  Website   : owlsec.org
#  Version   : v1.0
#  Year      : 2026
#
#  LEGAL NOTICE:
#  Deploy ONLY on infrastructure you own or are authorized
#  to operate. Credential logging is subject to local laws.
# ================================================================

from __future__ import annotations

import base64
import csv
import json
import os
from pathlib import Path
import shutil
import re
import signal
import socket
import sqlite3
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple
