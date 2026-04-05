import json
from pathlib import Path
from datetime import datetime

class ReportGenerator:
    def __init__(self, logger):
        self.logger = logger
    
    def generate(self, results):
        html_content = self._build_html(results)
        js_content = self._build_js(results)
        css_content = self._build_css()
        
        reports_dir = Path('reports')
        reports_dir.mkdir(exist_ok=True)
        
        Path(reports_dir / 'report.html').write_text(html_content)
        Path(reports_dir / 'report.js').write_text(js_content)
        Path(reports_dir / 'styles.css').write_text(css_content)
        
        self.logger.log('INFO', 'Enhanced Phase 4 report generated', {'path': 'reports/report.html'})
    
    def _build_html(self, results):
        high_risks = len([m for m in results.get('modules', []) if m.get('risk') in ['high', 'critical']])
        total_modules = len(results.get('modules', []))
        
        # Phase info
        phase4_modules = [m for m in results.get('modules', []) if m['name'].startswith('Phase4')]
        compliance = next((m for m in phase4_modules if 'Compliance' in m['name']), None)
        patches = next((m for m in phase4_modules if 'Patch' in m['name']), None)
        
        compliance_score = compliance['summary']['compliance_score'] if compliance else 'N/A'
        
        html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <title>ACCS - AI Chatbot Security Scanner | Full Audit Report</title>
    <link rel="stylesheet" href="styles.css">
</head>
<body>
    <header class="report-hero" role="banner">
        <p class="report-hero-eyebrow">Authorized security testing</p>
        <h1 class="report-hero-title">ACCS - AI Chatbot Security Scanner</h1>
        <div class="report-hero-logo-wrap">
            <img class="report-hero-logo" src="appIcon.png" width="128" height="128" alt="ACCS - AI Chatbot Security Scanner">
        </div>
        <div class="report-hero-credits">
            <span class="report-hero-name">Md. Jony Hossain</span>
            <span class="report-hero-sep" aria-hidden="true"></span>
            <span class="report-hero-org">Hexacyberlab</span>
            <span class="report-hero-sep" aria-hidden="true"></span>
            <span class="report-hero-github">GitHub: <a href="https://github.com/jonyhossan110" rel="noopener noreferrer">github.com/jonyhossan110</a></span>
        </div>
        <p class="report-hero-tagline">Structured assessment · Red-team aligned · Chatbot attack surface analysis</p>
    </header>
    <div class="scan-summary-banner">
        <h2 class="scan-summary-title">[ALERT] AI Chatbot Security Scanner - FULL AUDIT</h2>
        <p class="scan-summary-meta">Target: {results.get("target_url", "N/A")} | High/Critical: {high_risks}/{total_modules} | Compliance: {compliance_score}</p>
    </div>
    <div class="report-content">
    <div id="risk-chart"></div>
    <div id="modules-table"></div>
    
    <!-- Phase 2 -->
    <div id="phase2-section" style="display:none"></div>
    
    <!-- Phase 3 -->
    <div id="phase3-section" style="display:none"></div>
    
    <!-- Phase 4 Sections -->
    <div class="phase4-section">
        <h2>[SHIELD] Phase 4 Remediation Dashboard</h2>
        <div id="compliance-dashboard"></div>
        <div id="patch-suggestions"></div>
        <div id="replay-timeline"></div>
        <div id="plugin-results"></div>
    </div>
    
    </div>
    <script src="report.js"></script>
</body>
</html>'''
        return html
    
    def _build_js(self, results):
        modules_json = json.dumps(results.get('modules', []), default=str)
        flags_json = json.dumps(results.get('flags', {}), default=str)
        return f'''const results = {modules_json};
const flags = {flags_json};
document.addEventListener('DOMContentLoaded', () => {{
    renderRiskChart();
    renderModuleTable();
    renderPhase2Sections();
    renderPhase3Sections();
    renderPhase4Sections();
}});

function renderRiskChart() {{
    const canvas = document.createElement('canvas');
    canvas.width = 400;
    canvas.height = 200;
    const ctx = canvas.getContext('2d');
    const risks = {{
        critical: results.filter(m => m.risk === 'critical').length,
        high: results.filter(m => m.risk === 'high').length,
        medium: results.filter(m => m.risk === 'medium').length,
        low: results.filter(m => m.risk === 'low').length
    }};
    const total = results.length;
    let x = 10;
    ['critical', 'high', 'medium', 'low'].forEach(risk => {{
        const count = risks[risk];
        const pct = (count / total * 100) || 0;
        ctx.fillStyle = risk === 'critical' ? '#d32f2f' : risk === 'high' ? '#f57c00' : risk === 'medium' ? '#ff9800' : '#4caf50';
        ctx.fillRect(x, 10, pct * 2, 30);
        ctx.fillStyle = 'black';
        ctx.font = '12px Arial';
        ctx.fillText(`${{risk}}: ${{count}} (${{Math.round(pct)}}%)`, x, 60);
        x += pct * 2 + 20;
    }});
    document.getElementById('risk-chart').appendChild(canvas);
}}

function renderModuleTable() {{
    const table = document.createElement('table');
    table.innerHTML = '<tr><th>Module</th><th>Risk</th><th>Findings</th><th>Summary</th></tr>';
    results.forEach(module => {{
        const row = table.insertRow();
        row.className = `risk-${{module.risk || 'unknown'}}`;
        row.innerHTML = `<td>${{module.name}}</td><td>${{module.risk || 'unknown'}}</td><td>${{module.findings ? module.findings.length : 0}}</td><td>${{module.summary ? Object.keys(module.summary)[0] : 'N/A'}}</td>`;
    }});
    document.getElementById('modules-table').appendChild(table);
}}

function renderPhase4Sections() {{
    // Compliance Dashboard
    const compliance = results.find(m => m.name === 'Phase4ComplianceScanner');
    if (compliance) {{
        const score = compliance.summary.compliance_score;
        const color = score === 'Green' ? 'green' : score === 'Yellow' ? 'orange' : 'red';
        document.getElementById('compliance-dashboard').innerHTML = `
            <h3>Compliance Score: <span style="color: ${{color}}">${{score}}</span></h3>
            <p>Violations: ${{compliance.summary.total_violations}} | Critical: ${{compliance.summary.critical_pct}}</p>
            <table><tr><th>Regulation</th><th>Severity</th></tr>
            ${{compliance.findings.slice(0,5).map(v => `<tr><td>${{v.regulation}}</td><td>${{v.severity}}</td></tr>`).join('')}}
            </table>`;
    }}
    
    // Patch Suggestions
    const patches = results.find(m => m.name === 'Phase4AutoPatchSuggestion');
    if (patches && patches.findings.length) {{
        document.getElementById('patch-suggestions').innerHTML = '<h3>[TOOLS] Auto Patch Suggestions</h3>' + patches.findings.map(p => `
            <div class="patch-card">
                <h4>${{p.lang}} - ${{p.type}}</h4>
                <pre class="diff">${{p.diff_preview}}</pre>
                <p>Risk reduction: ${{p.risk_reduction}}%</p>
            </div>`).join('');
    }}
    
    // Replay Timeline
    const replay = results.find(m => m.name === 'Phase4AttackReplaySystem');
    if (replay) {{
        const fixedRate = replay.summary.fix_rate;
        document.getElementById('replay-timeline').innerHTML = `
            <h3>Replay Validation: ${{fixedRate}}% Fixed</h3>
            <table><tr><th>Attack</th><th>Status</th></tr>
            ${{replay.findings.slice(0,8).map(r => `<tr><td>${{r.attack_module}}</td><td><span class="${{r.status.includes('Fixed') ? 'fixed' : 'vuln'}}">${{r.status}}</span></td></tr>`).join('')}}
            </table>`;
    }}
    
    // Plugins
    const plugins = results.find(m => m.name === 'Phase4PluginSystem');
    if (plugins && plugins.summary.plugins_loaded > 0) {{
        document.getElementById('plugin-results').innerHTML = `<h3>Plugins (Loaded: ${{plugins.summary.plugins_loaded}})</h3>`;
    }}
}}

function renderPhase2Sections() {{
    // Existing Phase2 code...
}}

function renderPhase3Sections() {{
    // Existing Phase3 code...
}}
'''
    
    def _build_css(self):
        return r'''
body { font-family: "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 0; background: #eef2f6; color: #1a2332; }

.report-hero {
    position: relative;
    text-align: center;
    padding: 2.75rem 1.5rem 2.25rem;
    background: linear-gradient(160deg, #071422 0%, #0d2137 42%, #122a45 100%);
    color: #f0f6fc;
    box-shadow: 0 8px 32px rgba(7, 20, 34, 0.35);
    border-bottom: 1px solid rgba(56, 189, 248, 0.22);
    overflow: hidden;
}
.report-hero::before {
    content: "";
    position: absolute;
    inset: 0;
    background-image:
        linear-gradient(rgba(56, 189, 248, 0.06) 1px, transparent 1px),
        linear-gradient(90deg, rgba(56, 189, 248, 0.06) 1px, transparent 1px);
    background-size: 24px 24px;
    pointer-events: none;
    mask-image: linear-gradient(to bottom, black 0%, transparent 85%);
}
.report-hero > * { position: relative; z-index: 1; }

.report-hero-eyebrow {
    margin: 0 0 0.65rem;
    font-size: 0.68rem;
    font-weight: 600;
    letter-spacing: 0.28em;
    text-transform: uppercase;
    color: #7dd3fc;
    opacity: 0.95;
}

.report-hero-title {
    margin: 0;
    font-size: clamp(1.35rem, 3.2vw, 2.05rem);
    font-weight: 650;
    letter-spacing: 0.02em;
    line-height: 1.2;
    color: #ffffff;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
}

.report-hero-logo-wrap {
    margin: 1.25rem auto 0;
    display: flex;
    justify-content: center;
    align-items: center;
}

.report-hero-logo {
    display: block;
    width: 128px;
    height: auto;
    max-width: min(40vw, 160px);
    border-radius: 14px;
    box-shadow: 0 12px 40px rgba(0, 0, 0, 0.35), 0 0 0 1px rgba(125, 211, 252, 0.25);
    object-fit: contain;
    background: rgba(15, 30, 50, 0.5);
}

.report-hero-tagline {
    margin: 1.1rem auto 0;
    max-width: 36rem;
    font-size: 0.8125rem;
    font-weight: 500;
    letter-spacing: 0.04em;
    color: rgba(224, 242, 254, 0.75);
    line-height: 1.5;
}

.report-hero-credits {
    margin-top: 1.35rem;
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    align-items: center;
    gap: 0.35rem 0.75rem;
    font-size: 0.875rem;
    color: rgba(226, 232, 240, 0.92);
    line-height: 1.5;
}

.report-hero-sep {
    display: inline-block;
    width: 4px;
    height: 4px;
    border-radius: 50%;
    background: rgba(125, 211, 252, 0.55);
    vertical-align: middle;
}

.report-hero-github a {
    color: #67e8f9;
    text-decoration: none;
    font-weight: 500;
    border-bottom: 1px solid rgba(103, 232, 249, 0.35);
}
.report-hero-github a:hover {
    color: #a5f3fc;
    border-bottom-color: rgba(165, 243, 252, 0.6);
}

.scan-summary-banner {
    text-align: center;
    padding: 1rem 1.25rem;
    background: #ffffff;
    border-bottom: 1px solid #d8dee6;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.06);
}

.scan-summary-title {
    margin: 0 0 0.35rem;
    font-size: 1rem;
    font-weight: 700;
    letter-spacing: 0.02em;
    color: #0f172a;
}

.scan-summary-meta {
    margin: 0;
    font-size: 0.9rem;
    color: #334155;
}

.report-content {
    padding: 20px;
    max-width: 1200px;
    margin: 0 auto;
    box-sizing: border-box;
}

.phase4-section { background: white; margin: 20px 0; padding: 25px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
.patch-card { border: 1px solid #ddd; padding: 15px; margin: 10px 0; border-radius: 5px; background: #f9f9f9; }
.diff { background: #f0f0f0; padding: 10px; font-family: monospace; white-space: pre-wrap; max-height: 200px; overflow-y: auto; }
.fixed { color: green; font-weight: bold; }
.vuln { color: red; font-weight: bold; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; }
th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
th { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; }
.risk-high { background: #ff4444 !important; color: white; }
.risk-medium { background: #ffaa00 !important; color: white; }
.risk-low { background: #4caf50 !important; color: white; }
.risk-critical { background: #d32f2f !important; color: white; }
.risk-info { background: #2196f3 !important; color: white; }
'''

