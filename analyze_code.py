#!/usr/bin/env python3
"""Count total lines of code in ACSS project"""
import os
from pathlib import Path
from collections import defaultdict

def count_lines(file_path):
    """Count lines in a single file"""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            return len(f.readlines())
    except:
        return 0

def analyze_project(root_path):
    """Analyze entire project"""
    stats = {
        'total_files': 0,
        'total_lines': 0,
        'by_extension': defaultdict(lambda: {'files': 0, 'lines': 0}),
        'by_directory': defaultdict(lambda: {'files': 0, 'lines': 0}),
        'file_details': []
    }
    
    # Extensions to track
    code_extensions = {'.py', '.yaml', '.yml', '.json', '.md', '.txt', '.sh', 
                      '.dockerfile', '.gitignore', '.html', '.css', '.js'}
    
    # Directories to exclude
    exclude_dirs = {'__pycache__', '.git', 'venv', 'acss_env', 'logs', '.pytest_cache', '.mypy_cache'}
    
    for root, dirs, files in os.walk(root_path):
        # Remove excluded directories from traversal
        dirs[:] = [d for d in dirs if d not in exclude_dirs]
        
        rel_dir = os.path.relpath(root, root_path)
        
        for file in files:
            file_path = os.path.join(root, file)
            ext = os.path.splitext(file)[1].lower()
            
            # Only count code-related files
            if ext in code_extensions or file in ['Dockerfile', 'requirements.txt', 'TODO.md', 'README.md']:
                lines = count_lines(file_path)
                
                if lines > 0:
                    stats['total_files'] += 1
                    stats['total_lines'] += lines
                    
                    # Track by extension
                    stats['by_extension'][ext or file]['files'] += 1
                    stats['by_extension'][ext or file]['lines'] += lines
                    
                    # Track by directory
                    top_dir = rel_dir.split(os.sep)[0] if os.sep in rel_dir else rel_dir
                    stats['by_directory'][top_dir]['files'] += 1
                    stats['by_directory'][top_dir]['lines'] += lines
                    
                    # Store file details
                    stats['file_details'].append({
                        'path': os.path.relpath(file_path, root_path),
                        'lines': lines,
                        'ext': ext or file
                    })
    
    return stats

def print_report(stats):
    """Print formatted report"""
    print("=" * 80)
    print("ACSS PROJECT CODE ANALYSIS")
    print("=" * 80)
    print(f"\n📊 TOTAL STATISTICS:")
    print(f"   Total Files: {stats['total_files']}")
    print(f"   Total Lines: {stats['total_lines']:,}")
    print(f"   Average Lines/File: {stats['total_lines'] // stats['total_files'] if stats['total_files'] > 0 else 0}")
    
    print(f"\n📂 BY DIRECTORY:")
    sorted_dirs = sorted(stats['by_directory'].items(), 
                        key=lambda x: x[1]['lines'], reverse=True)
    for dirname, data in sorted_dirs:
        print(f"   {dirname:30s} | Files: {data['files']:3d} | Lines: {data['lines']:6,d}")
    
    print(f"\n📄 BY FILE TYPE:")
    sorted_exts = sorted(stats['by_extension'].items(), 
                        key=lambda x: x[1]['lines'], reverse=True)
    for ext, data in sorted_exts:
        ext_display = ext if ext else 'no_ext'
        print(f"   {ext_display:15s} | Files: {data['files']:3d} | Lines: {data['lines']:6,d}")
    
    print(f"\n🔝 TOP 20 LARGEST FILES:")
    sorted_files = sorted(stats['file_details'], key=lambda x: x['lines'], reverse=True)[:20]
    for i, file_info in enumerate(sorted_files, 1):
        print(f"   {i:2d}. {file_info['path']:60s} | {file_info['lines']:5,d} lines")
    
    print("\n" + "=" * 80)
    
    # Return stats for further use
    return stats

if __name__ == '__main__':
    current_dir = os.path.dirname(os.path.abspath(__file__))
    stats = analyze_project(current_dir)
    print_report(stats)
