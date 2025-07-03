#!/usr/bin/env python3
"""
Microsoft Edge Download Forensics Tool
Extracts and analyzes download artifacts from registry and databases
"""

import os
import json
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import argparse

# Registry parsing (simplified - would need python-registry for full implementation)
class RegistryParser:
    """Parses Edge download data from Windows registry"""
    
    def __init__(self, registry_path: str):
        self.registry_path = registry_path
        self.downloads = []
    
    def parse_download_data(self, binary_data: bytes) -> Dict:
        """Parse binary download data (simplified - actual format varies)"""
        try:
            # Simplified parsing - real implementation would handle protobuf/JSON
            # This is a placeholder for the actual binary format parsing
            return {
                'url': 'https://example.com/file.exe',
                'file_path': 'C:\\Users\\User\\Downloads\\file.exe',
                'start_time': datetime.now(timezone.utc),
                'end_time': datetime.now(timezone.utc),
                'interrupt_reason': 0,
                'referrer': 'https://example.com',
                'download_id': 'abc123'
            }
        except Exception as e:
            return {'error': str(e)}
    
    def extract_downloads(self) -> List[Dict]:
        """Extract download entries from registry"""
        # Placeholder - would use python-registry to parse NTUSER.DAT
        print(f"Parsing registry: {self.registry_path}")
        
        # Mock data for demonstration
        mock_downloads = [
            {
                'url': 'https://malware-site.com/trojan.exe',
                'file_path': 'C:\\Users\\User\\Downloads\\trojan.exe',
                'start_time': datetime(2024, 1, 15, 14, 30, tzinfo=timezone.utc),
                'end_time': None,
                'interrupt_reason': 3,
                'referrer': 'https://suspicious-site.com',
                'download_id': 'dl001'
            },
            {
                'url': 'https://github.com/user/repo/releases/download/v1.0/tool.zip',
                'file_path': 'C:\\Users\\User\\Downloads\\tool.zip',
                'start_time': datetime(2024, 1, 16, 10, 15, tzinfo=timezone.utc),
                'end_time': datetime(2024, 1, 16, 10, 16, tzinfo=timezone.utc),
                'interrupt_reason': 0,
                'referrer': 'https://github.com/user/repo',
                'download_id': 'dl002'
            }
        ]
        
        return mock_downloads

class InterruptMapper:
    """Maps Edge download interrupt codes to human-readable descriptions"""
    
    INTERRUPT_CODES = {
        0: "DOWNLOAD_INTERRUPT_REASON_NONE",
        1: "DOWNLOAD_INTERRUPT_REASON_FILE_ACCESS_DENIED",
        2: "DOWNLOAD_INTERRUPT_REASON_FILE_NO_SPACE",
        3: "DOWNLOAD_INTERRUPT_REASON_NETWORK_FAILED",
        4: "DOWNLOAD_INTERRUPT_REASON_NETWORK_TIMEOUT",
        5: "DOWNLOAD_INTERRUPT_REASON_FILE_BLOCKED",
        6: "DOWNLOAD_INTERRUPT_REASON_FILE_SECURITY_CHECK_FAILED",
        7: "DOWNLOAD_INTERRUPT_REASON_FILE_TOO_LARGE",
        8: "DOWNLOAD_INTERRUPT_REASON_FILE_VIRUS_INFECTED",
        9: "DOWNLOAD_INTERRUPT_REASON_FILE_TRANSIENT_ERROR",
        10: "DOWNLOAD_INTERRUPT_REASON_USER_CANCELED",
        11: "DOWNLOAD_INTERRUPT_REASON_USER_SHUTDOWN",
        12: "DOWNLOAD_INTERRUPT_REASON_CRASH"
    }
    
    @classmethod
    def get_reason(cls, code: int) -> str:
        """Get human-readable reason for interrupt code"""
        return cls.INTERRUPT_CODES.get(code, f"UNKNOWN_INTERRUPT_CODE_{code}")

class SqliteParser:
    """Parses Edge download history from SQLite database"""
    
    def __init__(self, db_path: str):
        self.db_path = db_path
    
    def extract_downloads(self) -> List[Dict]:
        """Extract downloads from Edge History database"""
        if not os.path.exists(self.db_path):
            return []
        
        downloads = []
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Query downloads table
            query = """
            SELECT 
                current_path, target_path, start_time, end_time,
                interrupt_reason, referrer, tab_url, id
            FROM downloads
            ORDER BY start_time DESC
            """
            
            cursor.execute(query)
            rows = cursor.fetchall()
            
            for row in rows:
                # Convert Chrome timestamps (microseconds since 1601-01-01)
                start_time = self._chrome_timestamp_to_datetime(row[2]) if row[2] else None
                end_time = self._chrome_timestamp_to_datetime(row[3]) if row[3] else None
                
                downloads.append({
                    'file_path': row[0] or row[1],
                    'target_path': row[1],
                    'start_time': start_time,
                    'end_time': end_time,
                    'interrupt_reason': row[4] or 0,
                    'referrer': row[5],
                    'url': row[6],
                    'download_id': str(row[7])
                })
            
            conn.close()
            
        except Exception as e:
            print(f"Error parsing SQLite database: {e}")
        
        return downloads
    
    def _chrome_timestamp_to_datetime(self, timestamp: int) -> datetime:
        """Convert Chrome timestamp to datetime"""
        # Chrome timestamps are microseconds since 1601-01-01
        epoch_start = datetime(1601, 1, 1, tzinfo=timezone.utc)
        return epoch_start + datetime.timedelta(microseconds=timestamp)

class TimelineBuilder:
    """Builds chronological timeline of download events"""
    
    def __init__(self):
        self.events = []
    
    def add_downloads(self, downloads: List[Dict], source: str):
        """Add downloads to timeline"""
        for dl in downloads:
            event = {
                'source': source,
                'timestamp': dl.get('start_time'),
                'event_type': 'download_start',
                'data': dl
            }
            self.events.append(event)
            
            if dl.get('end_time'):
                event = {
                    'source': source,
                    'timestamp': dl.get('end_time'),
                    'event_type': 'download_complete',
                    'data': dl
                }
                self.events.append(event)
    
    def build_timeline(self) -> List[Dict]:
        """Build sorted timeline"""
        # Filter out events without timestamps and sort
        valid_events = [e for e in self.events if e['timestamp']]
        return sorted(valid_events, key=lambda x: x['timestamp'])

class ReportGenerator:
    """Generates HTML and JSON reports"""
    
    def __init__(self, timeline: List[Dict]):
        self.timeline = timeline
    
    def generate_json(self, output_path: str):
        """Generate JSON report"""
        # Convert datetime objects to strings for JSON serialization
        json_data = []
        for event in self.timeline:
            event_copy = event.copy()
            if event_copy['timestamp']:
                event_copy['timestamp'] = event_copy['timestamp'].isoformat()
            json_data.append(event_copy)
        
        with open(output_path, 'w') as f:
            json.dump(json_data, f, indent=2, default=str)
    
    def generate_html(self, output_path: str):
        """Generate HTML report"""
        html_template = '''<!DOCTYPE html>
<html>
<head>
    <title>Edge Download Forensics Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
        .failed { color: red; }
        .success { color: green; }
        .timestamp { font-family: monospace; }
    </style>
</head>
<body>
    <h1>Microsoft Edge Download Forensics Report</h1>
    <p>Generated: {timestamp}</p>
    
    <h2>Summary</h2>
    <p>Total Events: {total_events}</p>
    <p>Failed Downloads: {failed_count}</p>
    <p>Successful Downloads: {success_count}</p>
    
    <h2>Download Timeline</h2>
    <table>
        <tr>
            <th>Timestamp</th>
            <th>Event</th>
            <th>URL</th>
            <th>File Path</th>
            <th>Status</th>
            <th>Interrupt Reason</th>
            <th>Source</th>
        </tr>
        {table_rows}
    </table>
</body>
</html>'''
        
        # Generate table rows
        table_rows = []
        failed_count = 0
        success_count = 0
        
        for event in self.timeline:
            data = event['data']
            interrupt_reason = data.get('interrupt_reason', 0)
            
            if interrupt_reason == 0:
                status_class = 'success'
                status_text = 'Success'
                if event['event_type'] == 'download_complete':
                    success_count += 1
            else:
                status_class = 'failed'
                status_text = 'Failed'
                if event['event_type'] == 'download_start':
                    failed_count += 1
            
            reason_text = InterruptMapper.get_reason(interrupt_reason)
            
            row = f'''
            <tr>
                <td class="timestamp">{event['timestamp'].strftime('%Y-%m-%d %H:%M:%S UTC') if event['timestamp'] else 'N/A'}</td>
                <td>{event['event_type']}</td>
                <td>{data.get('url', 'N/A')}</td>
                <td>{data.get('file_path', 'N/A')}</td>
                <td class="{status_class}">{status_text}</td>
                <td>{reason_text}</td>
                <td>{event['source']}</td>
            </tr>'''
            table_rows.append(row)
        
        html_content = html_template.format(
            timestamp=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
            total_events=len(self.timeline),
            failed_count=failed_count,
            success_count=success_count,
            table_rows=''.join(table_rows)
        )
        
        with open(output_path, 'w') as f:
            f.write(html_content)

def main():
    parser = argparse.ArgumentParser(description='Microsoft Edge Download Forensics Tool')
    parser.add_argument('--registry', help='Path to NTUSER.DAT registry file')
    parser.add_argument('--history', help='Path to Edge History SQLite database')
    parser.add_argument('--output', default='edge_downloads', help='Output file prefix')
    parser.add_argument('--format', choices=['html', 'json', 'both'], default='both', 
                       help='Output format')
    
    args = parser.parse_args()
    
    # Build timeline
    timeline_builder = TimelineBuilder()
    
    # Parse registry if provided
    if args.registry:
        print(f"Parsing registry: {args.registry}")
        reg_parser = RegistryParser(args.registry)
        reg_downloads = reg_parser.extract_downloads()
        timeline_builder.add_downloads(reg_downloads, 'registry')
        print(f"Found {len(reg_downloads)} registry entries")
    
    # Parse SQLite database if provided
    if args.history:
        print(f"Parsing SQLite database: {args.history}")
        sqlite_parser = SqliteParser(args.history)
        sqlite_downloads = sqlite_parser.extract_downloads()
        timeline_builder.add_downloads(sqlite_downloads, 'sqlite')
        print(f"Found {len(sqlite_downloads)} database entries")
    
    # Build timeline
    timeline = timeline_builder.build_timeline()
    print(f"Generated timeline with {len(timeline)} events")
    
    # Generate reports
    report_gen = ReportGenerator(timeline)
    
    if args.format in ['html', 'both']:
        html_file = f"{args.output}.html"
        report_gen.generate_html(html_file)
        print(f"HTML report generated: {html_file}")
    
    if args.format in ['json', 'both']:
        json_file = f"{args.output}.json"
        report_gen.generate_json(json_file)
        print(f"JSON report generated: {json_file}")

if __name__ == "__main__":
    main()