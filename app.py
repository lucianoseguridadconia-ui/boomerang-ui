from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from flask_bcrypt import Bcrypt
import sqlite3, subprocess, os

app = Flask(__name__)
app.secret_key = 'clave_secreta_cambia_esto'
bcrypt = Bcrypt(app)

DB_FILE = 'usuarios.db'
LOG_FILE = '/home/luciano/boomerang/logs/boomerang.log'

def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS usuarios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password TEXT NOT NULL)''')
    conn.commit()
    conn.close()

def proceso_activo(nombre):
    try:
        salida = subprocess.check_output(["pgrep", "-f", nombre])
        return True if salida else False
    except subprocess.CalledProcessError:
        return False

@app.route('/')
def index():
    if 'usuario' in session:
        mensaje = session.pop('mensaje', None)
        return render_template('panel.html', usuario=session['usuario'], mensaje=mensaje)
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        usuario = request.form['usuario']
        password = request.form['password']
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT password FROM usuarios WHERE username=?", (usuario,))
        row = c.fetchone()
        conn.close()
        if row and bcrypt.check_password_hash(row[0], password):
            session['usuario'] = usuario
            return redirect(url_for('index'))
        else:
            return "Usuario o contraseña incorrectos"
    return render_template('login.html')

@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if request.method == 'POST':
        usuario = request.form['usuario']
        password = bcrypt.generate_password_hash(request.form['password']).decode('utf-8')
        try:
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("INSERT INTO usuarios (username, password) VALUES (?, ?)", (usuario, password))
            conn.commit()
            conn.close()
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            return "El usuario ya existe"
    return render_template('registro.html')

@app.route('/iniciar')
def iniciar():
    subprocess.Popen(["/home/luciano/boomerang/boomerang.sh"])
    session['mensaje'] = "Boomerang iniciado correctamente."
    return redirect(url_for('index'))

@app.route('/detener')
def detener():
    subprocess.Popen(["/home/luciano/boomerang/stop.sh"])
    session['mensaje'] = "Boomerang detenido correctamente."
    return redirect(url_for('index'))

@app.route('/estado')
def estado():
    return jsonify({
        "suricata": proceso_activo("suricata"),
        "tcpdump": proceso_activo("tcpdump"),
        "watcher": proceso_activo("inotifywait")
    })

@app.route('/logs')
def logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r') as f:
            lineas = f.readlines()[-20:]
        return jsonify({"lineas": lineas})
    return jsonify({"lineas": ["No hay logs disponibles."]})

@app.route('/logout')
def logout():
    session.pop('usuario', None)
    return redirect(url_for('login'))

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
