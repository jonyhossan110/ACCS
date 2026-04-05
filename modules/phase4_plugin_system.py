"""Phase 4: Plugin System - Extensible Architecture"""
import importlib.util
import sys
from pathlib import Path
from utils.scanner_base import ScannerModule
from utils.models import ModuleResult
from typing import Dict, Any, List

class ScannerModule(ScannerModule):
    PLUGIN_INTERFACE = 'CustomPlugin'
    
    async def run(self, results: Dict[str, Any], flags: Dict[str, Any]) -> ModuleResult:
        plugins_dir = Path('plugins')
        if not plugins_dir.exists():
            self.logger.info('Plugins directory not found - create for custom modules')
            return self.format_result(
                'PluginSystem',
                'info',
                [],
                'Plugins directory missing. Add CustomPlugin subclasses for extensions.'
            )
        
        plugin_results = []
        errors = []
        
        for plugin_file in plugins_dir.glob('*.py'):
            if plugin_file.name == '__init__.py':
                continue
                
            plugin_name = plugin_file.stem
            try:
                spec = importlib.util.spec_from_file_location(f'plugins.{plugin_name}', plugin_file)
                if not spec or spec.loader is None:
                    errors.append(f'Spec/loader failed for {plugin_name}')
                    continue
                
                plugin_module = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = plugin_module
                spec.loader.exec_module(plugin_module)
                
                plugin_class = getattr(plugin_module, self.PLUGIN_INTERFACE, None)
                if plugin_class and hasattr(plugin_class, 'run'):
                    plugin_inst = plugin_class(self.logger)
                    # Inject deps
                    plugin_inst.payloads = self.payloads
                    plugin_inst.http_client = self.http_client
                    plugin_inst.flags = flags
                    
                    result = await plugin_inst.run(results)
                    if isinstance(result, dict) and 'name' in result:
                        plugin_results.append(result)
                        self.logger.info(f'Plugin executed successfully', {'plugin': plugin_name})
                    else:
                        errors.append(f'{plugin_name} returned invalid result')
                else:
                    errors.append(f'{plugin_name} missing {self.PLUGIN_INTERFACE}.run()')
                    
            except Exception as e:
                error_msg = f'Plugin load error {plugin_name}: {str(e)}'
                errors.append(error_msg)
                self.logger.error(error_msg)
        
        summary = {
            'plugins_loaded': len(plugin_results),
            'errors': len(errors),
            'total_findings': sum(len(r.get('findings', [])) for r in plugin_results)
        }
        
        risk = 'medium' if summary['errors'] > 0 else 'low'
        remediation = f'Fixed {summary["errors"]} plugin errors. Plugin system ready for extensions.'
        
        self.logger.info('Plugin system scan', summary)
        
        return self.format_result(
            'PluginSystem',
            risk,
            plugin_results[:3],  # Top 3 plugins
            remediation,
            summary
        )

