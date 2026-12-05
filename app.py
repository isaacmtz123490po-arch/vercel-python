import io
import zipfile
import datetime
from flask import Flask, request, send_file, render_template_string
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

app = Flask(__name__)

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Generador de certificados</title>
<body style="font-family:system-ui;max-width:480px;margin:40px auto;padding:0 16px">
<h2>Generador de certificados</h2>
<form method=post action=/generate>
<p><label>Dominio / Common Name<br><input name=cn value=localhost required style="width:100%;padding:8px"></label></p>
<p><label>Organizacion<br><input name=org value=Mi-Org style="width:100%;padding:8px"></label></p>
<p><label>Dias de validez<br><input name=days type=number value=365 min=1 max=3650 style="width:100%;padding:8px"></label></p>
<button style="padding:10px 18px">Generar y descargar .zip</button>
</form>
<p style="color:#666;font-size:13px">Crea una clave RSA 2048 y un certificado autofirmado nuevos en cada peticion. No se guarda nada.</p>
</body>"""


@app.route("/")
def home():
    return render_template_string(PAGE)


@app.route("/generate", methods=["GET", "POST"])
def generate():
    data = request.values
    cn = (data.get("cn") or "localhost").strip()[:63]
    org = (data.get("org") or "Mi-Org").strip()[:63]
    try:
        days = max(1, min(int(data.get("days", 365)), 3650))
    except ValueError:
        days = 365
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("cert.pem", cert_pem)
        z.writestr("key.pem", key_pem)
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True, download_name="certificado.zip")
