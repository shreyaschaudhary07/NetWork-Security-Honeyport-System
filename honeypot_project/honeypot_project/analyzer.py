import json
import logging
import pandas as pd
from utils import get_logger

logger = get_logger(__name__)

class CowrieAnalyzer:
    def __init__(self, log_path):
        self.log_path = log_path
        self.sessions = {}

    def parse_logs(self):
        try:
            with open(self.log_path, 'r') as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line.strip())
                        self._process_record(record)
                    except json.JSONDecodeError:
                        continue
        except FileNotFoundError:
            logger.error(f"Log file not found: {self.log_path}")
            return None
        
        return self._build_dataframe()

    def _process_record(self, record):
        session_id = record.get('session')
        # Some cowrie logs might not have a session id if they are startup logs etc.
        if not session_id:
            return
            
        if session_id not in self.sessions:
            self.sessions[session_id] = {
                'src_ip': record.get('src_ip', 'unknown'),
                'login_attempts': 0,
                'commands_run': 0,
                'duration': 0.0,
                'unique_users': set(),
                'unique_passwords': set(),
            }
            
        event_type = record.get('eventid')
        session = self.sessions[session_id]
        
        if event_type == 'cowrie.session.connect':
            session['src_ip'] = record.get('src_ip', session['src_ip'])
        elif event_type in ['cowrie.login.failed', 'cowrie.login.success']:
            session['login_attempts'] += 1
            if 'username' in record:
                session['unique_users'].add(record['username'])
            if 'password' in record:
                session['unique_passwords'].add(record['password'])
        elif event_type == 'cowrie.command.input':
            session['commands_run'] += 1
        elif event_type == 'cowrie.session.closed':
            session['duration'] = record.get('duration', 0.0)

    def _build_dataframe(self):
        data = []
        for sess_id, st in self.sessions.items():
            data.append({
                'session_id': sess_id,
                'src_ip': st['src_ip'],
                'login_attempts': st['login_attempts'],
                'commands_run': st['commands_run'],
                'duration': st['duration'],
                'unique_users': len(st['unique_users']),
                'unique_passwords': len(st['unique_passwords']),
            })
        df = pd.DataFrame(data)
        logger.info(f"Parsed {len(df)} sessions from logs.")
        return df

    def get_brute_force_ips(self, df, threshold=10):
        """Identify potential brute-force attacks based on login attempts."""
        if df is None or df.empty:
            return pd.Series(dtype=int)
            
        ip_login_counts = df.groupby('src_ip')['login_attempts'].sum()
        brute_force = ip_login_counts[ip_login_counts >= threshold]
        logger.info(f"Identified {len(brute_force)} potential brute-force IPs.")
        return brute_force
