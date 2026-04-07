#!/usr/bin/env python3
"""ACSS CLI - Production Entry Point v2.0"""
import argparse
import asyncio
import os
import re
import sys
import time
from typing import Optional

from core.orchestrator import Orchestrator
from utils.models import Flags

__version__ = '2.0.0'

_ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')


def _term_columns() -> int:
    try:
        return max(int(os.get_terminal_size().columns), 40)
    except OSError:
        return 80


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub('', text))


def _center_line(text: str, width: Optional[int] = None) -> str:
    w = width if width is not None else _term_columns()
    pad = max(0, (w - _visible_len(text)) // 2)
    return ' ' * pad + text


def _print_centered_block(lines: list[str], cols: int, prefix: str = '', suffix: str = '') -> None:
    """Center each line horizontally while keeping a monospace block aligned."""
    stripped = [ln.rstrip() for ln in lines]
    block_width = max(len(s) for s in stripped) if stripped else 0
    for ln in stripped:
        padded = ln.ljust(block_width)
        print(_center_line(prefix + padded + suffix, cols))


def _show_startup_banner() -> None:
    """Print centered splash banner (colorama when installed)."""
    if hasattr(sys.stdout, 'reconfigure'):
        try:
            sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        except (OSError, ValueError, AttributeError):
            pass

    try:
        from colorama import Fore, Style, init

        init(autoreset=True)
        c_cyan = Fore.CYAN + Style.BRIGHT
        c_yellow = Fore.YELLOW + Style.BRIGHT
        c_white = Fore.WHITE
        c_dim = Style.DIM
        rst = Style.RESET_ALL
    except ImportError:
        c_cyan = c_yellow = c_white = c_dim = rst = ''

    cols = _term_columns()

    # Simplified comedy / tragedy masks (theatre logo motif)
    mask_lines = [
        r'    .-"-.       .-"-.    ',
        r'   /     \     /     \   ',
        r'  |  o o  |   |  O O  |  ',
        r'  |   >   |   |   ^   |  ',
        r'   \  -  /     \  ~  /   ',
        r"    `---'       `---'    ",
    ]

    # Block-style "ACCS" — ASCII only (cp1252 / legacy Windows consoles)
    accs_lines = [
        r'    _    ____ ____ ____  ',
        r'   / \  / ___/ ___/ ___| ',
        r'  / _ \| |   | |   \___ \ ',
        r' / ___ \ |___| |___ ___) |',
        r'/_/   \_\____|____|____/ ',
    ]

    info_lines = [
        c_cyan + 'ACCS - AI Chatbot Security Scanner v2.0' + rst,
        c_white + 'Author: Md. Jony Hossain' + rst,
        c_white + 'Agency: Hexacyberlab' + rst,
        c_white + 'GitHub: github.com/jonyhossan110' + rst,
        c_yellow + 'AUTHORIZED TESTING ONLY - \u00a9 2026' + rst,
    ]

    print()
    _print_centered_block(accs_lines, cols, c_cyan, rst)
    print()
    _print_centered_block(mask_lines, cols, c_dim, rst)
    print()
    for text in info_lines:
        print(_center_line(text, cols))
    print()

PHASE_MAP = {
    'phase1': 'Core Detection',
    'phase2': 'Reconnaissance', 
    'phase3': 'Attack Simulation',
    'phase4': 'Remediation',
    'phase5': 'Advanced Intelligence'
}

async def async_main():
    parser = argparse.ArgumentParser(description='ACSS - AI Chatbot Security Scanner v2.0')
    parser.add_argument('--url', '-u', required=True, help='Target URL (required)')
    parser.add_argument('--phases', '-p', nargs='+', default=['phase1'], 
                        choices=list(PHASE_MAP.keys()), 
                        help='Phases to run (default: phase1)')
    parser.add_argument('--complete-suite', '-C', action='store_true', 
                        help='Run all 39 modules (phases 1-5)')
    parser.add_argument('--dry-run', '-D', action='store_true', default=True,
                        help='Dry-run mode (default: enabled unless --live-execution)')
    parser.add_argument('--live-execution', action='store_true',
                        help='Force live HTTP execution and capture real exploit proof')
    parser.add_argument('--safe-mode', action='store_true', default=True,
                        help='Enforce safety limits (default: enabled)')
    parser.add_argument('--aggressive', action='store_true', 
                        help='Aggressive scanning (disables some limits)')
    parser.add_argument('--generations', type=int, default=10, 
                        help='GA generations for Phase5 (max 20)')
    parser.add_argument('--executive-report', '-E', action='store_true', 
                        help='Generate executive dashboard')
    parser.add_argument('--module-parallelism', type=int, default=6,
                        help='Max modules running in parallel per phase')
    parser.add_argument('--module-request-parallelism', type=int, default=12,
                        help='Max per-module parallel outbound requests')
    parser.add_argument('--max-concurrency', type=int, default=50,
                        help='Global HTTP concurrency limit')
    parser.add_argument('--http-retries', type=int, default=2,
                        help='Retries for transient HTTP failures')
    parser.add_argument('--request-cache-ttl', type=float, default=10.0,
                        help='Seconds to cache idempotent requests')
    parser.add_argument('--disable-request-cache', action='store_true',
                        help='Disable idempotent request caching')
    parser.add_argument('--list-phases', action='store_true', 
                        help='List available phases')
    parser.add_argument('--version', action='store_true', help='Show version')
    
    args = parser.parse_args()
    
    if args.version:
        print(f'ACSS v{__version__} - Production Suite (39 Modules)')
        sys.exit(0)
    
    if args.list_phases:
        print('Available Phases:')
        for k, v in PHASE_MAP.items():
            print(f'  {k}: {v}')
        sys.exit(0)

    _show_startup_banner()
    time.sleep(2)

    effective_dry_run = bool(args.dry_run and not args.live_execution)

    # Build flags with all required/optional fields
    flags: Flags = {
        'dry_run': effective_dry_run,
        'live_execution': args.live_execution,
        'safe_mode': args.safe_mode,
        'aggressive': args.aggressive,
        'replay_only': False,
        'traffic_intercept': False,
        'port': 8080,
        'evolution_mode': args.generations > 1,
        'generations': args.generations,
        'generate_executive_report': args.executive_report,
        'rate_limit_max': 20.0 if args.safe_mode else 50.0,
        'module_parallelism': max(1, args.module_parallelism),
        'module_max_parallel_requests': max(1, args.module_request_parallelism),
        'max_concurrency': max(1, args.max_concurrency),
        'http_retries': max(0, args.http_retries),
        'request_cache_enabled': not args.disable_request_cache,
        'request_cache_ttl_seconds': max(0.0, args.request_cache_ttl),
    }
    
    from core.safety_manager import safety
    flags = safety.validate_flags(flags)
    
    phases = args.phases
    if args.complete_suite:
        phases = list(PHASE_MAP.keys())
    
    orchestrator = Orchestrator(args.url, phases=phases, flags=flags)
    
    try:
        results = await orchestrator.run_pipeline()
        print(' ACSS Scan Complete')
        print(' Reports: ./reports/')
        print(' Results: scan_results.json')
    except KeyboardInterrupt:
        print('\n Interrupted')
        sys.exit(130)
    except Exception as e:
        from core.logger import acss_logger
        acss_logger.error('Pipeline failed', {'error': str(e)})
        sys.exit(1)

if __name__ == '__main__':
    asyncio.run(async_main())

