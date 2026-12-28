def start_engine():
    subprocess.run(["sudo", sys.executable, "engine.py"], cwd=PROJECT_DIR)   # Ctrl+C returns to the menu

def collect_baseline():
    subprocess.run(["sudo", sys.executable, "monitor.py", "baseline"], cwd=PROJECT_DIR)
