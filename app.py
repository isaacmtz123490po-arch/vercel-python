import io
import zipfile
import datetime
import ipaddress
import plistlib
import uuid
from urllib.parse import urlsplit
from flask import Flask, request, send_file, render_template_string
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import pkcs12, pkcs7

app = Flask(__name__)

DHPARAM = b"""-----BEGIN DH PARAMETERS-----
MIICCAKCAgEAyT6LzpwVFS3gryIo29J5icvgxCnCebcdSe/NHMkD8dKJf8suFCg3
O2+dguLakSVif/t6dhImxInJk230HmfC8q93hdcg/j8rLGJYDKu3ik6H//BAHKIv
j5O9yjU3rXCfmVJQic2Nne39sg3CreAepEts2TvYHhVv3TEAzEqCtOuTjgDv0ntJ
Gwpj+BJBRQGG9NvprX1YGJ7WOFBP/hWU7d6tgvE6Xa7T/u9QIKpYHMIkcN/l3ZFB
chZEqVlyrcngtSXCROTPcDOQ6Q8QzhaBJS+Z6rcsd7X+haiQqvoFcmaJ08Ks6LQC
ZIL2EtYJw8V8z7C0igVEBIADZBI6OTbuuhDwRw//zU1uq52Oc48CIZlGxTYG/Evq
o9EWAXUYVzWkDSTeBH1r4z/qLPE2cnhtMxbFxuvK53jGB0emy2y1Ei6IhKshJ5qX
IB/aE7SSHyQ3MDHHkCmQJCsOd4Mo26YX61NZ+n501XjqpCBQ2+DfZCBh8Va2wDyv
A2Ryg9SUz8j0AXViRNMJgJrr446yro/FuJZwnQcO3WQnXeqSBnURqKjmqkeFP+d8
6mk2tqJaY507lRNqtGlLnj7f5RNoBFJDCLBNurVgfvq9TCVWKDIFD4vZRjCrnl6I
rD693XKIHUCWOjMh1if6omGXKHH40QuME2gNa50+YPn1iYDl88uDbbMCAQI=
-----END DH PARAMETERS-----
"""

PAGE = """<!doctype html><html lang=es><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=color-scheme content=dark>
<title>Generador de certificados</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;font-family:system-ui,-apple-system,Segoe UI,sans-serif;color:#e6e8ee;
background:radial-gradient(1200px 600px at 20% -10%,#1b2450 0,transparent 60%),radial-gradient(900px 500px at 100% 0,#2a1650 0,transparent 55%),#0b0d14;padding:24px 16px}
.card{max-width:520px;margin:0 auto;background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.09);border-radius:20px;padding:28px 24px;backdrop-filter:blur(10px);box-shadow:0 20px 60px rgba(0,0,0,.45)}
h1{margin:0 0 4px;font-size:24px;letter-spacing:-.02em}
.sub{margin:0 0 22px;color:#8b90a3;font-size:14px}
label{display:block;font-size:13px;color:#aab0c4;margin:0 0 6px}
.f{margin-bottom:16px}
input,select{width:100%;padding:12px 14px;font-size:16px;color:#fff;background:#12151f;border:1px solid #262b3d;border-radius:12px;outline:none;transition:.15s}
input:focus,select:focus{border-color:#7c8cff;box-shadow:0 0 0 3px rgba(124,140,255,.2)}
input::placeholder{color:#555b72}
.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.opts{margin:6px 0 20px;display:grid;gap:8px}
.c{display:flex;align-items:center;gap:10px;margin:0;padding:11px 14px;background:#12151f;border:1px solid #262b3d;border-radius:12px;font-size:14px;color:#cfd3e3;cursor:pointer}
.c input{width:18px;height:18px;padding:0;accent-color:#7c8cff;flex:none}
button{width:100%;padding:14px;font-size:16px;font-weight:600;color:#fff;border:0;border-radius:12px;cursor:pointer;background:linear-gradient(135deg,#6a7bff,#a05cff);box-shadow:0 8px 24px rgba(106,123,255,.35);transition:.15s}
button:hover{transform:translateY(-1px);filter:brightness(1.08)}
details.help{margin-top:18px;background:#12151f;border:1px solid #262b3d;border-radius:12px;padding:12px 14px;color:#cfd3e3;font-size:14px}
details.help summary{cursor:pointer;font-weight:600;color:#aab0c4}
details.help ol{margin:10px 0;padding-left:20px;line-height:1.6}
details.help p{margin:8px 0 0;color:#8b90a3;font-size:13px}
.foot{margin:16px 0 0;text-align:center;color:#6b7089;font-size:12px}
</style>
<body><div class=card>
<h1>Generador de certificados</h1>
<p class=sub>Claves y certificados nuevos en cada descarga.</p>
<form method=post action=/generate>
<div class=f><label>Dominio / Common Name</label><input name=cn value=localhost required></div>
<div class=row>
<div class=f><label>Organizacion</label><input name=org value=Mi-Org></div>
<div class=f><label>Dias de validez</label><input name=days type=number value=365 min=1 max=3650></div>
</div>
<div class=f><label>Nombres alternativos (SAN), separados por coma</label><input name=sans placeholder="www.ejemplo.com, 192.168.1.10"></div>
<div class=row>
<div class=f><label>Tipo de clave</label>
<select name=keytype>
<option value=rsa2048>RSA 2048</option>
<option value=rsa3072>RSA 3072</option>
<option value=rsa4096>RSA 4096</option>
<option value=ec256>EC P-256</option>
<option value=ec384>EC P-384</option>
</select></div>
<div class=f><label>Modo</label>
<select name=mode>
<option value=self>Autofirmado</option>
<option value=ca>CA propia + certificado</option>
<option value=mitm>CA para mitmproxy + iOS (trafico)</option>
<option value=proxypin>CA para ProxyPin (sin PC)</option>
</select></div>
</div>
<div class=f><label>Proxy para iOS (opcional): IP y puerto</label>
<div class=row><input name=phost placeholder="IP o URL: 192.168.1.50 / https://www.ejemplo.com"><input name=pport type=number placeholder="Puerto (8080)"></div></div>
<div class=row>
<div class=f><label>Nombre del WiFi (SSID)</label><input name=pssid placeholder="MiWiFi"></div>
<div class=f><label>Contrasena WiFi (opcional)</label><input name=ppass type=password autocomplete=off></div>
</div>
<div class=f><label>Contrasena del .p12 para ProxyPin (vacio = proxypin)</label><input name=p12pass type=password autocomplete=off placeholder="proxypin"></div>
<div class=f><label>Firmar perfil iOS como (opcional)</label><input name=sname value=Mtzisaac.m></div>
<div class=opts>
<label class=c><input type=checkbox name=p12 value=1> .p12 (Windows) y .cer (Android)</label>
<label class=c><input type=checkbox name=ios value=1> Perfil iOS (.mobileconfig) en el zip</label>
<label class=c><input type=checkbox name=iosonly value=1> Solo el perfil iOS (abrir directo en iPhone/iPad)</label>
<label class=c><input type=checkbox name=crl value=1> CRL vacia (solo modo CA)</label>
<label class=c><input type=checkbox name=dh value=1> dhparam.pem</label>
</div>
<button>Generar y descargar</button>
</form>
<details class=help>
<summary>Como hacer la CA de confianza en iPhone</summary>
<ol>
<li>Abre el archivo .mobileconfig en Safari o en Archivos.</li>
<li>Ve a Ajustes &gt; General &gt; VPN y gestion de dispositivos, toca el perfil y elige Instalar.</li>
<li>Ve a Ajustes &gt; General &gt; Informacion &gt; Ajustes de confianza de certificados y activa la CA.</li>
</ol>
<p>Notas: el modo Autofirmado no es una CA y no aparece en esa lista. Que diga "No verificado" es normal. Para quitarlo: Ajustes &gt; General &gt; VPN y gestion de dispositivos &gt; toca el perfil &gt; Eliminar perfil.</p>
</details>
<p class=foot>No se guarda nada en el servidor.</p>
</div></body></html>"""

PEM = serialization.Encoding.PEM
NOENC = serialization.NoEncryption()


def new_key(kind):
    if kind.startswith("ec"):
        return ec.generate_private_key(ec.SECP384R1() if kind == "ec384" else ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))


def key_pem(key):
    return key.private_bytes(PEM, serialization.PrivateFormat.TraditionalOpenSSL, NOENC)


def norm_host(text):
    """Acepta URL (http/https/www/ruta/puerto) o IP y devuelve (host, puerto|None)."""
    t = (text or "").strip()
    if not t:
        return "", None
    u = urlsplit(t if "://" in t else "//" + t)
    host = (u.hostname or "").strip().rstrip(".")
    try:
        port = u.port
    except ValueError:
        port = None
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            host = host.encode("idna").decode().lower()
        except UnicodeError:
            host = ""
    return host, port


def parse_sans(text, cn):
    out, seen = [], set()
    for item in [norm_host(x)[0] for x in [cn] + (text or "").split(",")]:
        if not item or item in seen:
            continue
        seen.add(item)
        try:
            out.append(x509.IPAddress(ipaddress.ip_address(item)))
        except ValueError:
            try:
                out.append(x509.DNSName(item.encode("idna").decode()))
            except UnicodeError:
                pass
    return out


def make_ca(org, cn, key, days):
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=2))
        .not_valid_after(now - datetime.timedelta(days=2) + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert


def make_leaf(cn, org, sans, days, leaf_key, ca_key=None, ca_cert=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    subject = x509.Name(attrs)
    issuer = ca_cert.subject if ca_cert else subject
    b = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=2))
        .not_valid_after(now - datetime.timedelta(days=2) + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
    )
    if ca_cert is not None:
        try:
            ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
            aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)
        except x509.ExtensionNotFound:
            aki = x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key())
        b = b.add_extension(aki, critical=False)
    return b.sign(ca_key or leaf_key, hashes.SHA256())


def make_crl(ca_key, ca_cert):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - datetime.timedelta(days=2))
        .next_update(now - datetime.timedelta(days=2) + datetime.timedelta(days=7))
        .add_extension(x509.CRLNumber(1000), False)
        .sign(ca_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def sign_profile(data, signer_name):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, signer_name)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
         .sign(key, hashes.SHA256()))
    return pkcs7.PKCS7SignatureBuilder().set_data(data).add_signer(c, key, hashes.SHA256()).sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])


def ios_profile(cert, name, proxy=None):
    pid = str(uuid.uuid4()).upper()
    payload = {
        "PayloadType": "com.apple.security.root",
        "PayloadVersion": 1,
        "PayloadIdentifier": "com.certgen.cert." + pid,
        "PayloadUUID": pid,
        "PayloadDisplayName": name,
        "PayloadContent": cert.public_bytes(serialization.Encoding.DER),
    }
    content = [payload]
    if proxy:
        wid = str(uuid.uuid4()).upper()
        w = {
            "PayloadType": "com.apple.wifi.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": "com.certgen.wifi." + wid,
            "PayloadUUID": wid,
            "PayloadDisplayName": "WiFi " + proxy["ssid"],
            "SSID_STR": proxy["ssid"],
            "HIDDEN_NETWORK": False,
            "AutoJoin": True,
            "EncryptionType": "WPA" if proxy["pw"] else "None",
            "ProxyType": "Manual",
            "ProxyServer": proxy["host"],
            "ProxyServerPort": proxy["port"],
        }
        if proxy["pw"]:
            w["Password"] = proxy["pw"]
        content.append(w)
    pr = str(uuid.uuid4()).upper()
    out = plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": "com.certgen.profile." + pr,
        "PayloadUUID": pr,
        "PayloadDisplayName": name,
        "PayloadDescription": "Instala el certificado " + name,
        "PayloadContent": content,
    })
    sname = (request.values.get("sname") or "").strip()[:63]
    return sign_profile(out, sname) if sname else out


@app.route("/")
def home():
    return render_template_string(PAGE)


@app.route("/generate", methods=["GET", "POST"])
def generate():
    d = request.values
    cn = (d.get("cn") or "localhost").strip()[:63]
    org = (d.get("org") or "Mi-Org").strip()[:63]
    try:
        days = max(1, min(int(d.get("days", 365)), 3650))
    except ValueError:
        days = 365
    kind = d.get("keytype", "rsa2048")
    if kind not in ("rsa2048", "rsa3072", "rsa4096", "ec256", "ec384"):
        kind = "rsa2048"
    mode = d.get("mode", "self")
    sans = parse_sans(d.get("sans"), cn)
    want_p12, want_crl, want_dh = d.get("p12"), d.get("crl"), d.get("dh")
    want_ios, ios_only = d.get("ios") or d.get("iosonly"), d.get("iosonly")

    px = None
    host, url_port = norm_host(d.get("phost"))
    ssid = (d.get("pssid") or "").strip()
    if host and ssid:
        try:
            port = int(d.get("pport") or url_port or 8080)
            if url_port and not (d.get("pport") or "").strip():
                port = url_port
        except ValueError:
            port = 8080
        px = {"host": host, "port": port, "ssid": ssid, "pw": d.get("ppass") or ""}
        want_ios = want_ios or "1"
    files = {}
    if mode == "proxypin":
        # ProxyPin (Importar CA P12) necesita clave privada + certificado CA en un P12.
        # Se usa RSA porque ProxyPin firma los certificados de cada sitio con esta clave;
        # 3DES + MAC SHA1 es el cifrado P12 que ProxyPin e iOS leen sin problemas.
        bits = int(kind[3:]) if kind.startswith("rsa") else 2048
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        ca = make_ca(org, f"{org} ProxyPin CA", key, 3650)
        pw = (d.get("p12pass") or "proxypin").encode()
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder()
               .kdf_rounds(2048)
               .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
               .hmac_hash(hashes.SHA1())
               .build(pw))
        files["ProxyPinCA.p12"] = pkcs12.serialize_key_and_certificates(
            b"ProxyPin CA", key, ca, None, enc)
        files["ProxyPinCA.crt"] = ca.public_bytes(PEM)
        # Perfil solo con la CA: ProxyPin hace de proxy en el mismo telefono (VPN local),
        # por eso no se agrega el WiFi con proxy manual aunque se llenen esos campos.
        files["ProxyPinCA.mobileconfig"] = ios_profile(ca, f"{org} ProxyPin CA")
        files["LEEME.txt"] = (
            "1. En ProxyPin: Ajustes > HTTPS (certificado) > Importar CA P12 > elige ProxyPinCA.p12 "
            "y escribe la contrasena " + ("que pusiste" if d.get("p12pass") else "proxypin") + ".\n"
            "2. iPhone: abre ProxyPinCA.mobileconfig, instalalo en Ajustes > General > VPN y gestion de dispositivos "
            "y activa la confianza en Ajustes > General > Informacion > Ajustes de confianza de certificados.\n"
            "   Android: instala ProxyPinCA.crt en Ajustes > Seguridad > Cifrado y credenciales > Instalar certificado > Certificado de CA "
            "(muchas apps de Android 7+ ignoran CAs de usuario).\n"
            "3. Inicia la captura en ProxyPin. No uses proxy en el WiFi: ProxyPin trabaja como VPN local.\n"
            "Las apps con certificate pinning no se pueden leer. Usalo solo en tus propios dispositivos "
            "y guarda ProxyPinCA.p12 en secreto: contiene la clave privada.\n").encode()
        if ios_only:
            return send_file(io.BytesIO(files["ProxyPinCA.mobileconfig"]),
                             mimetype="application/x-apple-aspen-config", as_attachment=True,
                             download_name="ProxyPinCA.mobileconfig")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for n, c in files.items():
                z.writestr(n, c)
        buf.seek(0)
        return send_file(buf, mimetype="application/zip", as_attachment=True, download_name="proxypin-ca.zip")
    if mode == "mitm":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048 if kind in ("ec256", "ec384") else int(kind[3:]))
        ca = make_ca("mitmproxy", "mitmproxy", key, 3650)
        ca_pem = ca.public_bytes(PEM)
        files["mitmproxy-ca.pem"] = key_pem(key) + ca_pem
        files["mitmproxy-ca-cert.pem"] = ca_pem
        files["mitmproxy-ca-cert.cer"] = ca_pem
        files["mitmproxy-ca.p12"] = pkcs12.serialize_key_and_certificates(
            b"mitmproxy", key, ca, None, NOENC)
        files["mitmproxy-ca-cert.p12"] = pkcs12.serialize_key_and_certificates(
            b"mitmproxy", None, ca, None, NOENC)
        files["mitmproxy-ca-cert.mobileconfig"] = ios_profile(ca, "mitmproxy", px)
        files["mitmproxy-dhparam.pem"] = DHPARAM
        mport = px["port"] if px else 8080
        files["config.yaml"] = (
            "# Copiar a ~/.mitmproxy/config.yaml (Windows: %%USERPROFILE%%\\.mitmproxy\\config.yaml)\n"
            "listen_host: 0.0.0.0\n"
            "listen_port: %d\n"
            "mode:\n  - regular\n"
            "ssl_insecure: false\n" % mport).encode()
        files["iniciar-mitmproxy.txt"] = (
            "Instala mitmproxy (https://mitmproxy.org) y ejecuta en tu computadora:\n\n"
            "  mitmweb --listen-host 0.0.0.0 --listen-port %d\n\n"
            "Abre http://127.0.0.1:8081 para ver el trafico de las apps del iPhone.\n"
            "El iPhone y la computadora deben estar en la misma WiFi, con el proxy del WiFi apuntando a la IP de la computadora y el puerto %d.\n"
            "Las apps con certificate pinning no se pueden leer con ninguna CA.\n" % (mport, mport)).encode()
        files["LEEME.txt"] = ("iPhone: abre mitmproxy-ca-cert.mobileconfig (o envialo por AirDrop/Archivos), instalalo en Ajustes > General > VPN y gestion de dispositivos, "
            "y activalo en Ajustes > General > Informacion > Ajustes de confianza de certificados.\n"
            "mitmproxy: copia mitmproxy-ca.pem, mitmproxy-ca-cert.pem y mitmproxy-dhparam.pem a ~/.mitmproxy/ (reemplaza los existentes).\n"
            "Guarda mitmproxy-ca.pem en secreto: contiene la clave privada.\n").encode()
        if ios_only:
            return send_file(io.BytesIO(files["mitmproxy-ca-cert.mobileconfig"]),
                             mimetype="application/x-apple-aspen-config", as_attachment=True,
                             download_name="mitmproxy-ca-cert.mobileconfig")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for n, c in files.items():
                z.writestr(n, c)
        buf.seek(0)
        return send_file(buf, mimetype="application/zip", as_attachment=True, download_name="mitmproxy-ca.zip")
    if mode == "ca":
        ca_key = new_key(kind)
        ca = make_ca(org, f"{org} CA", ca_key, 3650)
        leaf_key = new_key(kind)
        leaf = make_leaf(cn, org, sans, days, leaf_key, ca_key, ca)
        ca_pem = ca.public_bytes(PEM)
        files["ca.pem"] = key_pem(ca_key) + ca_pem
        files["ca-cert.pem"] = ca_pem
        files["cert.pem"] = leaf.public_bytes(PEM) + ca_pem
        files["key.pem"] = key_pem(leaf_key)
        if want_p12:
            files["ca-cert.cer"] = ca_pem
            files["ca.p12"] = pkcs12.serialize_key_and_certificates(
                org.encode(), ca_key, ca, None, NOENC)
            files["ca-cert.p12"] = pkcs12.serialize_key_and_certificates(
                org.encode(), None, ca, None, NOENC)
            files["cert.p12"] = pkcs12.serialize_key_and_certificates(
                cn.encode(), leaf_key, leaf, [ca], NOENC)
        if want_ios:
            files["ca.mobileconfig"] = ios_profile(ca, f"{org} CA", px)
        if want_crl:
            files["ca.crl"] = make_crl(ca_key, ca)
    else:
        key = new_key(kind)
        cert = make_leaf(cn, org, sans, days, key)
        files["cert.pem"] = cert.public_bytes(PEM)
        files["key.pem"] = key_pem(key)
        if want_p12:
            files["cert.cer"] = files["cert.pem"]
            files["cert.p12"] = pkcs12.serialize_key_and_certificates(
                cn.encode(), key, cert, None, NOENC)
    if want_ios and mode != "ca":
        files["cert.mobileconfig"] = ios_profile(cert, cn, px)
    if ios_only:
        n = "ca.mobileconfig" if mode == "ca" else "cert.mobileconfig"
        return send_file(io.BytesIO(files[n]), mimetype="application/x-apple-aspen-config",
                         as_attachment=True, download_name=n)
    if want_dh:
        files["dhparam.pem"] = DHPARAM

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, c in files.items():
            z.writestr(n, c)
    buf.seek(0)
    return send_file(buf, mimetype="application/zip", as_attachment=True,
                     download_name="certificado.zip")
