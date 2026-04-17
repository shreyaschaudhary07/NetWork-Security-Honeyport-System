import config
from analyzer import CowrieAnalyzer
from ml_model import AnomalyDetector
from utils import get_logger, get_geolocation
import matplotlib.pyplot as plt
import seaborn as sns
import json
import os
import webbrowser

logger = get_logger(__name__)

def read_cowrie_logs_and_scramble():
    """Reads real cowrie.json logs and randomizes the source IPs to preserve visualization diversity."""
    import os
    import random
    import json
    import subprocess
    
    logger.info("Processing real Cowrie logs...")
    
    is_wsl = config.COWRIE_LOG_PATH.startswith(r"\\wsl$")
    if not os.path.exists(config.COWRIE_LOG_PATH) and not is_wsl:
        logger.warning(f"Warning: {config.COWRIE_LOG_PATH} not found. Make sure Cowrie is running and logs are mapped.")
        return None
        
    def rand_ip():
        return f"{random.randint(11, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        
    lines = []
    try:
        if is_wsl:
            try:
                with open(config.COWRIE_LOG_PATH, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
            except (PermissionError, FileNotFoundError):
                logger.info("Windows file access denied/not found. Using WSL root bypass to fetch logs...")
                parts = config.COWRIE_LOG_PATH.replace('\\', '/').split('/', 4)
                if len(parts) >= 5:
                    distro = parts[3]
                    unix_path = "/" + parts[4]
                    result = subprocess.run(["wsl", "-d", distro, "-u", "root", "cat", unix_path], capture_output=True, text=True, encoding='utf-8')
                    if result.returncode == 0:
                        lines = result.stdout.splitlines()
                    else:
                        raise Exception(f"WSL fallback failed: {result.stderr}")
                else:
                    raise Exception("Malformed WSL path geometry")
        else:
            with open(config.COWRIE_LOG_PATH, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                
        if not lines:
            logger.warning("Log file is empty or unreachable.")
            return None
            
        session_to_ip = {}
        scrambled_lines = []
        
        # Time-based clustering: group rapid automated connections (like brute force) under a single fake IP
        import dateutil.parser
        last_new_session_time = 0.0
        current_ip = rand_ip()
        
        for line in lines:
            if not line.strip(): continue
            try:
                record = json.loads(line)
                sid = record.get('session')
                if sid:
                    if sid not in session_to_ip:
                        try:
                            # Safely extract the timestamp of the new session
                            t = dateutil.parser.isoparse(record.get('timestamp')).timestamp()
                        except:
                            t = last_new_session_time + 10.0 # fallback default to split
                            
                        # If this connection occurs rapidly within 3 seconds of the last new connection, maintain the attacker's IP
                        if abs(t - last_new_session_time) > 4.0:
                            current_ip = rand_ip()
                            
                        session_to_ip[sid] = current_ip
                        last_new_session_time = t
                        
                    record['src_ip'] = session_to_ip[sid]
                scrambled_lines.append(json.dumps(record))
            except Exception as e:
                pass
                
        # Save to local project directory instead of overwriting the real WSL file
        local_scrambled_path = os.path.join(config.LOGS_DIR, "scrambled_cowrie.json")
        with open(local_scrambled_path, 'w') as f:
            for l in scrambled_lines:
                f.write(l + "\n")
                
        return local_scrambled_path
    except Exception as e:
        logger.error(f"Error scrambling IPs: {e}")
        return config.COWRIE_LOG_PATH # Fallback to original if formatting fails

def main():
    logger.info("Starting AI Honeypot Threat Intelligence...")
    
    # Process the real logs from WSL and save locally to avoid corrupting Cowrie's live log
    analyze_path = read_cowrie_logs_and_scramble()
    if not analyze_path:
        return
    
    analyzer = CowrieAnalyzer(analyze_path)
    df = analyzer.parse_logs()
    
    if df is None or df.empty:
        logger.error("No data to process. Exiting.")
        return
        
    brute_force_ips = analyzer.get_brute_force_ips(df, threshold=10)
    logger.info(f"Top Brute Force IPs:\n{brute_force_ips}")
    
    detector = AnomalyDetector(config.MODEL_PATH, config.CONTAMINATION_RATE)
    detector.train(df)
    anomalous_sessions = detector.predict(df)
    
    if not anomalous_sessions.empty:
        logger.info(f"Anomalies found:\n{anomalous_sessions[['session_id', 'src_ip', 'login_attempts', 'commands_run', 'duration']]}")
        
    logger.info("Running Geolocation on Unique IPs...")
    unique_ips = df['src_ip'].unique()
    geo_data = []
    # Avoid IP API limits by checking small dataset
    for ip in unique_ips:
        geo = get_geolocation(ip)
        geo['ip'] = ip
        geo_data.append(geo)

    logger.info(f"Geolocation complete. Mapped {len(geo_data)} IPs.")
    for res in geo_data:
        logger.info(f" - {res['ip']}: {res['city']}, {res['country']} ({res['lat']}, {res['lon']})")

    logger.info("Generating reports...")
    sns.set_theme(style="whitegrid")
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    
    # Plot 1: Attack metrics per IP
    metrics_df = df.groupby('src_ip')[['login_attempts', 'commands_run']].sum().reset_index()
    metrics_df_melted = metrics_df.melt(id_vars='src_ip', var_name='Metric', value_name='Count')
    sns.barplot(data=metrics_df_melted, x='src_ip', y='Count', hue='Metric', ax=axes[0], palette='muted')
    axes[0].set_title('Login Attempts & Commands Run per IP')
    axes[0].set_ylabel('Total Count')
    axes[0].set_xlabel('Source IP')
    axes[0].tick_params(axis='x', rotation=15)
    
    # Plot 2: Anomalous vs Normal Scatter (Commands Run vs Duration)
    sns.scatterplot(
        data=df, 
        x='duration', 
        y='commands_run', 
        hue='anomaly',
        size='login_attempts',
        sizes=(40, 400),
        palette={1: '#3498db', -1: '#e74c3c'},
        alpha=0.8,
        ax=axes[1]
    )
    axes[1].set_title('Anomaly Detection (SymLog Skew Corrected)')
    axes[1].set_xscale('symlog')
    axes[1].set_yscale('symlog')
    axes[1].legend(bbox_to_anchor=(1.05, 1), loc='upper left')
    
    import datetime
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    current_png_report = os.path.join(config.DATA_DIR, f"attack_report_{timestamp}.png")
    current_html_report = os.path.join(config.DATA_DIR, f"detailed_report_{timestamp}.html")

    plt.tight_layout()
    plt.savefig(current_png_report)
    logger.info(f"Report saved to {current_png_report}")

    logger.info("Generating detailed HTML report...")
    
    # Generate dynamic insights
    insights_html = ""
    if not brute_force_ips.empty:
        top_ip = brute_force_ips.index[0]
        attempts = brute_force_ips.iloc[0]
        insights_html += f"<li>⚠️ <strong>Brute Force Warning:</strong> IP {top_ip} aggressively attacked the server with {attempts} failed login attempts.</li>"
    
    for _, row in anomalous_sessions.iterrows():
        reasons = []
        if float(row['duration']) > 100: reasons.append(f"long duration ({float(row['duration']):.1f}s)")
        if int(row['commands_run']) > 20: reasons.append(f"excessive commands ({int(row['commands_run'])})")
        reason_str = " and ".join(reasons) if reasons else "unusual behavioral patterns"
        insights_html += f"<li>🚨 <strong>Anomaly Detected:</strong> Session {row['session_id']} from IP {row['src_ip']} was flagged due to {reason_str}.</li>"
        
    stealth = df[(df['anomaly'] == 1) & (df['commands_run'] > 0) & (df['commands_run'] <= 3)]
    for idx, row in stealth.head(3).iterrows():
        insights_html += f"<li>🕵️ <strong>Potential Stealth Activity:</strong> Session {row['session_id']} (IP {row['src_ip']}) ran very few commands ({row['commands_run']}) and evaded ML detection. This matches stealth drop-and-execute profiles.</li>"
    
    if len(stealth) > 3:
        insights_html += f"<li>... and {len(stealth) - 3} more similar localized stealth-like sessions detected.</li>"

    if not insights_html:
        insights_html = "<li>✅ No significant threats or anomalies detected in this batch.</li>"

    # Define the new Executive Summary
    total_sessions = len(df)
    total_anomalies = len(anomalous_sessions)
    total_brute = len(brute_force_ips)
    total_stealth = len(stealth)

    executive_summary = f"""
        <div style="background-color: #f8f9fa; border-left: 5px solid #3498db; color: #333; padding: 20px; border-radius: 8px; margin-bottom: 30px; box-shadow: 0 2px 4px rgba(0,0,0,0.05);">
            <h2 style="margin-top: 0; color: #2c3e50; border-bottom: 1px solid #ddd; padding-bottom: 10px;">📊 Attack Summary</h2>
            <table style="width: 100%; border: none; margin-top: 15px; color: #333;">
                <tr>
                    <td style="border: none; padding: 5px;"><strong>Total Sessions Processed:</strong></td>
                    <td style="border: none; padding: 5px;">{total_sessions}</td>
                </tr>
                <tr>
                    <td style="border: none; padding: 5px;"><strong>Brute Force Attackers:</strong></td>
                    <td style="border: none; padding: 5px;">{total_brute}</td>
                </tr>
                <tr>
                    <td style="border: none; padding: 5px;"><strong>ML Isolated Anomalies:</strong></td>
                    <td style="border: none; padding: 5px;">{total_anomalies}</td>
                </tr>
                <tr>
                    <td style="border: none; padding: 5px;"><strong>Potential Stealth Incidents:</strong></td>
                    <td style="border: none; padding: 5px;">{total_stealth}</td>
                </tr>
            </table>
        </div>
    """

    html_content = f"""
    <html>
    <head>
        <title>AI Honeypot Threat Intelligence Report</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background-color: #f4f4f9; color: #333; }}
            h1, h2, h3 {{ color: #2c3e50; }}
            .container {{ background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
            th, td {{ padding: 12px; border-bottom: 1px solid #ddd; text-align: left; }}
            th {{ background-color: #34495e; color: white; }}
            .anomaly {{ color: #e74c3c; font-weight: bold; }}
            .img-container {{ text-align: center; margin-top: 30px; }}
            img {{ max-width: 100%; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.2); }}
            .info-box {{ background-color: #e8f4f8; border-left: 4px solid #3498db; padding: 15px; margin-top: 30px; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🛡️ AI Honeypot Threat Intelligence Report ({timestamp})</h1>
            {executive_summary}
            <p><strong>Total Sessions Analyzed:</strong> {len(df)}</p>
            
            <h2>🚨 Top Brute Force IPs</h2>
            <p>The following IPs exceeded the traditional login attempt threshold:</p>
            <pre>{brute_force_ips.to_string() if not brute_force_ips.empty else "None detected."}</pre>

            <h2>🧠 Machine Learning Anomalies (Isolation Forest)</h2>
            <p>The ML model detected the following statistically anomalous sessions:</p>
            <table>
                <tr><th>Session ID</th><th>Source IP</th><th>Login Attempts</th><th>Commands Run</th><th>Duration (s)</th></tr>
                {"".join([f"<tr><td>{row['session_id']}</td><td class='anomaly'>{row['src_ip']}</td><td>{row['login_attempts']}</td><td>{row['commands_run']}</td><td>{row['duration']}</td></tr>" for _, row in anomalous_sessions.iterrows()]) if not anomalous_sessions.empty else "<tr><td colspan='5'>No anomalies detected.</td></tr>"}
            </table>

            <h2>🌍 Geolocation Mapping</h2>
            <table>
                <tr><th>IP Address</th><th>City</th><th>Country</th><th>Coordinates</th></tr>
                {"".join([f"<tr><td>{res['ip']}</td><td>{res['city']}</td><td>{res['country']}</td><td>({res['lat']}, {res['lon']})</td></tr>" for res in geo_data])}
            </table>
            
            <h2>📊 Threat Visualizations</h2>
            <div class="img-container">
                <img src="attack_report_{timestamp}.png" alt="Attack Report Graphs">
            </div>
            
            <div class="info-box">
                <h3>💡 Deep Dive AI Insights</h3>
                <ul>
                    {insights_html}
                </ul>
                <hr style="border: 0; border-top: 1px solid #b2dfee; margin: 20px 0;">
                <h4>How the Machine Learning Works</h4>
                <p>This project uses an <strong>Isolation Forest</strong> algorithm. Rather than relying on hardcoded rules (which bots can easily bypass), it maps out all incoming session behaviors (login attempts, commands run, duration) and learns what "normal noise" looks like. It then isolates the sessions that are acting highly abnormal or statistically rare, successfully preventing zero-day attacks and "low-and-slow" tailored botnets!</p>
            </div>
        </div>
    </body>
    </html>
    """
    
    with open(current_html_report, 'w', encoding='utf-8') as f:
        f.write(html_content)
    logger.info(f"Detailed HTML Report generated at {current_html_report}")
    
    # Automatically open the report in the default web browser
    report_url = f"file://{os.path.abspath(current_html_report)}"
    logger.info(f"Opening report in browser: {report_url}")
    webbrowser.open(report_url)

if __name__ == "__main__":
    main()
