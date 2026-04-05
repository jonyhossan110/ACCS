"""Typed Orchestrator - Async Pipeline Coordination"""
from __future__ import annotations
from typing import TYPE_CHECKING, List, Dict, Optional, Any
if TYPE_CHECKING:
    from core.pipeline_manager import PipelineManager
    from core.safety_manager import safety
    from core.logger import acss_logger
    from utils.models import ScanResults, Flags
    from modules.report_generator import ReportGenerator
import asyncio
from pathlib import Path
from core.logger import acss_logger

class Orchestrator:
    def __init__(self, target_url: str, logger=acss_logger, phases: Optional[List[str]] = None, flags: Optional[Dict] = None):
        self.target_url = target_url
        self.logger = logger
        self.phases = phases or ['phase1']
        from core.safety_manager import safety
        self.flags = safety.validate_flags(flags or {})
        
        # Safety check
        if not safety.validate_target(target_url):
            raise ValueError(f'Target {target_url} forbidden by safety policy')
    
    async def run_pipeline(self) -> 'ScanResults':
        """Async orchestrator entrypoint"""
        current_task = asyncio.current_task()
        task_name = current_task.get_name() if current_task else 'unknown'
        trace_id = f'acss-{task_name}'
        
        with self.logger.trace(trace_id):
            self.logger.info('Starting ACSS Pipeline', {
                'target': self.target_url,
                'phases': self.phases,
                'flags': dict(self.flags)
            })
            
            from core.pipeline_manager import PipelineManager
            pipeline: PipelineManager = PipelineManager(self.logger)
            results = await pipeline.run_pipeline(self.target_url, self.phases, self.flags)
            if not isinstance(results, dict):
                raise TypeError('Pipeline must return a dict-shaped ScanResults')
            
            # Generate reports
            await self._generate_reports(results)
            
            self.logger.info('Pipeline complete', {'modules_run': len(results['modules'])})
            return results
    
    async def _generate_reports(self, results: 'ScanResults'):
        """Generate all reports"""
        Path('reports').mkdir(exist_ok=True)
        
        # Core report
        from modules.report_generator import ReportGenerator
        report_gen = ReportGenerator(self.logger)
        report_gen.generate(results)
        
        # Executive if flagged
        if self.flags.get('generate_executive_report', False):
            exec_path = Path('reports') / 'executive_summary.html'
            exec_html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>ACSS Executive Summary</title>
    <script src="https://d3js.org/d3.v7.min.js"></script>
</head>
<body>
    <h1>ACSS Audit: {self.target_url}</h1>
    <div id="risk-chart"></div>
    <script>
        console.log('ACSS Dashboard Ready');
    </script>
</body>
</html>
            """.strip()
            exec_path.write_text(exec_html)
            self.logger.info('Executive report generated', {'path': str(exec_path)})

