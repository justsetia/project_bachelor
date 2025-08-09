import threading
import time
import random
from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from collections import defaultdict

NUM_THREADS = 7
CLIENTS_PER_THREAD = 3
TOTAL_CLIENTS = NUM_THREADS * CLIENTS_PER_THREAD

app = Flask(__name__)
app.secret_key = 'your_secret_key'

message_log = []
client_status = {i: 'active' for i in range(TOTAL_CLIENTS)}
traffic_stats = defaultdict(int)
client_ips = {}

VALID_USERNAME = 'admin'
VALID_PASSWORD = 'password'

client_uptime = defaultdict(lambda: 0)
client_last_seen = defaultdict(lambda: "-")

client_latency = defaultdict(int)         # client_id -> ms (unused for manual changes now)
client_failure_rate = defaultdict(float)  # client_id -> 0.0 to 1.0 (can be changed only programmatically)
ddos_targets = {}                         # attacker_id -> target_id


class Client:
    def __init__(self, client_id, controller):
        self.client_id = client_id
        self.ip = f"192.168.0.{client_id + 1}"
        client_ips[self.client_id] = self.ip
        self.controller = controller
        self.blocked = False

    def run(self):
        while True:
            if not self.blocked:
                # Random chance to simulate events (automatic only)
                # Start a simulated short DDoS from this client to another (1% chance)
                if random.random() < 0.01:
                    target = random.randint(0, TOTAL_CLIENTS - 1)
                    while target == self.client_id:
                        target = random.randint(0, TOTAL_CLIENTS - 1)
                    ddos_targets[self.client_id] = target
                    message_log.append(("Simulated DDoS Started", self.client_id, target, time.time()))
                    # Auto-stop after a few seconds
                    threading.Timer(random.randint(3, 8), lambda cid=self.client_id: ddos_targets.pop(cid, None)).start()

                # Temporary packet loss spike (2% chance)
                elif random.random() < 0.02:
                    old_rate = client_failure_rate[self.client_id]
                    client_failure_rate[self.client_id] = max(old_rate, 0.5)  # temporary 50% drop
                    message_log.append(("Simulated Packet Loss Spike", self.client_id, time.time()))
                    # Restore previous rate after 5 seconds
                    threading.Timer(5, lambda cid=self.client_id, rate=old_rate: client_failure_rate.__setitem__(cid, rate)).start()

                # Choose a target (prefer ddos target if set)
                target = ddos_targets.get(self.client_id)
                if target is None:
                    target = random.randint(0, TOTAL_CLIENTS - 1)
                    while target == self.client_id:
                        target = random.randint(0, TOTAL_CLIENTS - 1)

                # Send a message (this will use failure_rate/latency as simulated)
                self.controller.send_message(self.client_id, target)

            # small random sleep to simulate traffic cadence
            time.sleep(random.uniform(5, 50) / 1000)


class ThreadNode(threading.Thread):
    def __init__(self, thread_id, controller):
        super().__init__()
        self.thread_id = thread_id
        self.controller = controller
        self.clients = [Client(thread_id * CLIENTS_PER_THREAD + i, controller) for i in range(CLIENTS_PER_THREAD)]

    def run(self):
        for client in self.clients:
            threading.Thread(target=client.run, daemon=True).start()


class TrafficController:
    def __init__(self):
        self.clients = {}
        self.blocked_clients = set()

    def register_client(self, client):
        self.clients[client.client_id] = client

    def send_message(self, source_id, dest_id):
        now = time.time()
        client_last_seen[source_id] = now
        client_uptime[source_id] += 1

        # If destination client doesn't exist, skip
        if dest_id not in client_ips:
            message_log.append(("Unreachable", source_id, dest_id, time.time()))
            return

        # Blocked?
        if source_id in self.blocked_clients or dest_id in self.blocked_clients:
            message_log.append(("Blocked", source_id, dest_id, time.time()))
            return

        # Drop simulation based on failure rate (which may be changed automatically)
        if random.random() < client_failure_rate[source_id]:
            message_log.append(("Dropped", source_id, dest_id, time.time()))
            return

        # Simulate latency if set (milliseconds)
        latency = client_latency[source_id] / 1000.0
        if latency > 0:
            time.sleep(latency)

        message_log.append(("Message", source_id, dest_id, time.time()))
        traffic_stats[source_id] += 1

    def block_client(self, client_id):
        self.blocked_clients.add(client_id)
        if client_id in self.clients:
            self.clients[client_id].blocked = True
        client_status[client_id] = 'blocked'
        message_log.append(("Admin Block", client_id, time.time()))

    def unblock_client(self, client_id):
        self.blocked_clients.discard(client_id)
        if client_id in self.clients:
            self.clients[client_id].blocked = False
        client_status[client_id] = 'active'
        message_log.append(("Admin Unblock", client_id, time.time()))


controller = TrafficController()


def start_simulation():
    for i in range(NUM_THREADS):
        thread_node = ThreadNode(i, controller)
        for client in thread_node.clients:
            controller.register_client(client)
        thread_node.start()


# ========== ROUTES ==========

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        if username == VALID_USERNAME and password == VALID_PASSWORD:
            session['logged_in'] = True
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error="Invalid credentials")
    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('index.html')


# Keep the original pages so menu/buttons won't 404
@app.route('/log')
def log_page():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('log.html')


@app.route('/monitor')
def monitor():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('monitor.html')


@app.route('/scan')
def scan():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    return render_template('scan.html')


@app.route('/controls')
def controls():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    # controls.html will NOT include manual DDoS/latency controls per your request
    return render_template('controls.html')



@app.route('/data')
def get_data():
    if not session.get('logged_in'):
        return jsonify({})

    # Prepare status, uptime, traffic keyed by IP
    status_by_ip = {}
    uptime_by_ip = {}
    traffic_by_ip = {}
    last_seen_by_ip = {}

    for cid, ip in client_ips.items():
        status_by_ip[ip] = client_status.get(cid, 'unknown')
        uptime_by_ip[ip] = client_uptime.get(cid, 0)
        traffic_by_ip[ip] = traffic_stats.get(cid, 0)
        ts = client_last_seen.get(cid, "-")
        if isinstance(ts, (int, float)):
            last_seen_by_ip[ip] = time.strftime('%H:%M:%S', time.localtime(ts))
        else:
            last_seen_by_ip[ip] = "-"

    # Format logs to use IPs & readable time
    formatted_logs = []
    for entry in message_log[-50:]:
        if isinstance(entry, tuple) or isinstance(entry, list):
            event = entry[0]
            src_ip = client_ips.get(entry[1], entry[1]) if len(entry) > 1 else "-"
            dst_ip = client_ips.get(entry[2], entry[2]) if len(entry) > 2 else "-"
            timestamp = entry[3] if len(entry) > 3 else None
            if isinstance(timestamp, (int, float)):
                timestamp = time.strftime('%H:%M:%S', time.localtime(timestamp))
            formatted_logs.append([event, src_ip, dst_ip, timestamp])
        else:
            formatted_logs.append(entry)

    return jsonify({
        'log': formatted_logs,
        'client_ips': client_ips,
        'status': status_by_ip,
        'traffic': traffic_by_ip,
        'uptime': uptime_by_ip,
        'last_seen': last_seen_by_ip,
    })


# Admin actions that you might still want:
@app.route('/block', methods=['POST'])
def block():
    if not session.get('logged_in'):
        return ('Unauthorized', 401)
    data = request.get_json()
    ip = data.get('ip')
    if not ip:
        return ('Bad Request: IP required', 400)

    # find client id by IP
    client_id = None
    for cid, cip in client_ips.items():
        if cip == ip:
            client_id = cid
            break
    if client_id is None:
        return ('Client with IP not found', 404)

    controller.block_client(client_id)
    return ('', 204)


@app.route('/unblock', methods=['POST'])
def unblock():
    if not session.get('logged_in'):
        return ('Unauthorized', 401)
    data = request.get_json()
    ip = data.get('ip')
    if not ip:
        return ('Bad Request: IP required', 400)

    client_id = None
    for cid, cip in client_ips.items():
        if cip == ip:
            client_id = cid
            break
    if client_id is None:
        return ('Client with IP not found', 404)

    controller.unblock_client(client_id)
    return ('', 204)


@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))


# ========== RUN APP ==========
if __name__ == '__main__':
    start_simulation()
    # start flask
    app.run(debug=True)
