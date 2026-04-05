"""Production Logger - Structured JSON + Rotation"""
from __future__ import annotations
import json
import datetime
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Dict, Any, Optional
import contextvars
from contextlib import contextmanager
import sys

trace_id_ctx = contextvars.ContextVar('trace_id', default='GLOBAL')

class StructuredJSONFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            'timestamp': datetime.datetime.fromtimestamp(record.created).isoformat(),
            'level': record.levelname,
            'message': record.getMessage(),
            'logger': record.name,
            'trace_id': trace_id_ctx.get(),
            'module': record.module,
            'function': record.funcName,
            'line': record.lineno,
            'details': getattr(record, 'details', None)
        }
        return json.dumps(log_entry, default=str)

class Logger:
    def __init__(self, name: str = 'acss', log_dir: str = 'logs'):
        self.path = Path(log_dir) / f'{name}.log'
        self.path.parent.mkdir(exist_ok=True)
        
        self.logger = logging.getLogger(name)
        if self.logger.handlers:  # Avoid dup handlers
            return
            
        # File handler with rotation
        fh = RotatingFileHandler(
            self.path, maxBytes=10*1024*1024, backupCount=5, encoding='utf-8'
        )
        fh.setFormatter(StructuredJSONFormatter())
        self.logger.addHandler(fh)
        self.logger.setLevel(logging.INFO)
        
        # Console handler (JSON) - fixed indentation
        ch = logging.StreamHandler(sys.stdout)
        ch.setFormatter(StructuredJSONFormatter())
        self.logger.addHandler(ch)
        self.logger.propagate = False
        if sys.platform == "win32":
            # Windows-specific adjustments if needed
            pass
    
    def log(self, level: str, message: str, details: Optional[Dict[str, Any]] = None):
        lvl = getattr(logging, level.upper(), logging.INFO)
        record = self.logger.makeRecord(self.logger.name, lvl, '', 0, message, (), None)
        record.details = details or {}
        self.logger.handle(record)
    
    def debug(self, msg: str, details=None): self.log('DEBUG', msg, details)
    def info(self, msg: str, details=None): self.log('INFO', msg, details)
    def warning(self, msg: str, details=None): self.log('WARNING', msg, details)
    def error(self, msg: str, details=None): self.log('ERROR', msg, details)
    def critical(self, msg: str, details=None): self.log('CRITICAL', msg, details)
    
    def log_summary(self, results: Dict):
        self.info('Scan Summary', {'results': results})
    
    @contextmanager
    def trace(self, trace_id: str):
        token = trace_id_ctx.set(trace_id)
        try:
            yield
        finally:
            trace_id_ctx.reset(token)

# Global convenience - safe init
acss_logger = Logger('acss')

