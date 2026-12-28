# engine.py
import monitor, detection, mitigation, alerts

def handle(row):
    res = detection.analyze(row)
    if res["status"] == "NORMAL":
        mitigation.expire()
        return
    actions = mitigation.respond(res)
    alerts.write(row, res, actions)

if __name__ == "__main__":
    mitigation.setup()
    try:
        monitor.run("live", handle)
    finally:
        mitigation.cleanup()      # always remove iptables rules on Ctrl+C
