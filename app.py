import sqlite3
import string
import random
import time
import os
from flask import Flask, request, jsonify, render_template, g, abort

app = Flask(__name__)
DATABASE = 'melt.db'
MAX_CONTENT_LENGTH = 500000

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        db.execute('''
            CREATE TABLE IF NOT EXISTS Document (
                id TEXT PRIMARY KEY,
                title TEXT,
                content TEXT,
                date_created INTEGER,
                date_modified INTEGER,
                password TEXT,
                ip_address TEXT
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS RateLimit (
                ip_address TEXT,
                timestamp INTEGER
            )
        ''')
        db.commit()

def generate_id(length=8):
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(length))

def generate_password(length=12):
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(length))

def get_real_ip():
    if request.headers.getlist("X-Forwarded-For"):
        return request.headers.getlist("X-Forwarded-For")[0].split(',')[0].strip()
    elif request.headers.get("X-Real-IP"):
        return request.headers.get("X-Real-IP")
    else:
        return request.remote_addr

def check_rate_limit(ip):
    db = get_db()
    now = int(time.time())
    window_start = now - 60
    
    if random.random() < 0.1:
        db.execute("DELETE FROM RateLimit WHERE timestamp < ?", (window_start,))
        
    cursor = db.execute("SELECT COUNT(*) FROM RateLimit WHERE ip_address = ? AND timestamp >= ?", (ip, window_start))
    count = cursor.fetchone()[0]
    
    if count >= 10:
        return False
        
    db.execute("INSERT INTO RateLimit (ip_address, timestamp) VALUES (?, ?)", (ip, now))
    db.commit()
    return True

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/edit')
def edit_page():
    return render_template('edit_page.html')

@app.route('/upload', methods=['POST'])
def upload():
    ip = get_real_ip()
    if not check_rate_limit(ip):
        return jsonify({"error": "Rate limit exceeded. Try again in a minute."}), 429
        
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid JSON"}), 400
        
    content = data.get('content', '')
    title = data.get('title', '')
    
    if not content:
        return jsonify({"error": "Content is required"}), 400
        
    if len(content) > MAX_CONTENT_LENGTH:
        return jsonify({"error": "Content exceeds max length of 500k characters"}), 400
        
    doc_id = generate_id()
    password = generate_password()
    now = int(time.time())
    
    db = get_db()
    while db.execute("SELECT id FROM Document WHERE id = ?", (doc_id,)).fetchone() is not None:
        doc_id = generate_id()
        
    db.execute(
        "INSERT INTO Document (id, title, content, date_created, date_modified, password, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (doc_id, title, content, now, now, password, ip)
    )
    db.commit()
    
    return jsonify({
        "url": request.host_url + doc_id,
        "id": doc_id,
        "password": password
    })

@app.route('/<doc_id>')
def view_document(doc_id):
    db = get_db()
    doc = db.execute("SELECT * FROM Document WHERE id = ?", (doc_id,)).fetchone()
    if not doc:
        abort(404)
    return render_template('view.html', doc=doc)

@app.route('/api/get_document', methods=['POST'])
def api_get_document():
    ip = get_real_ip()
    if not check_rate_limit(ip):
        return jsonify({"error": "Rate limit exceeded."}), 429

    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid JSON"}), 400
        
    doc_id = data.get('id')
    password = data.get('password')
    if not doc_id or not password:
        return jsonify({"error": "Missing id or password"}), 400

    db = get_db()
    doc = db.execute("SELECT * FROM Document WHERE id = ?", (doc_id,)).fetchone()
    if not doc:
        return jsonify({"error": "Document not found"}), 404
    if doc['password'] != password:
        return jsonify({"error": "Incorrect password"}), 403
        
    return jsonify({"title": doc['title'], "content": doc['content']})

@app.route('/api/edit', methods=['POST'])
def api_edit():
    ip = get_real_ip()
    if not check_rate_limit(ip):
        return jsonify({"error": "Rate limit exceeded."}), 429
        
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid JSON"}), 400
        
    doc_id = data.get('id')
    password = data.get('password')
    content = data.get('content')
    title = data.get('title', '')
    
    if not doc_id or not password or not content:
        return jsonify({"error": "Missing id, password, or content"}), 400
        
    if len(content) > MAX_CONTENT_LENGTH:
        return jsonify({"error": "Content exceeds max length of 500k characters"}), 400
        
    db = get_db()
    doc = db.execute("SELECT * FROM Document WHERE id = ?", (doc_id,)).fetchone()
    
    if not doc:
        return jsonify({"error": "Document not found"}), 404
    if doc['password'] != password:
        return jsonify({"error": "Incorrect password"}), 403
        
    now = int(time.time())
    db.execute(
        "UPDATE Document SET title = ?, content = ?, date_modified = ? WHERE id = ?",
        (title, content, now, doc_id)
    )
    db.commit()
    
    return jsonify({"success": True, "url": request.host_url + doc_id})

@app.route('/api/delete', methods=['POST'])
def api_delete():
    ip = get_real_ip()
    if not check_rate_limit(ip):
        return jsonify({"error": "Rate limit exceeded."}), 429
        
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid JSON"}), 400
        
    doc_id = data.get('id')
    password = data.get('password')
    
    if not doc_id or not password:
        return jsonify({"error": "Missing id or password"}), 400
        
    db = get_db()
    doc = db.execute("SELECT * FROM Document WHERE id = ?", (doc_id,)).fetchone()
    
    if not doc:
        return jsonify({"error": "Document not found"}), 404
    if doc['password'] != password:
        return jsonify({"error": "Incorrect password"}), 403
        
    db.execute("DELETE FROM Document WHERE id = ?", (doc_id,))
    db.commit()
    
    return jsonify({"success": True})

if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        init_db()
    app.run(debug=True, port=5000)
