import io
import zipfile
import datetime
import ipaddress
import plistlib
import uuid
from flask import Flask, request, send_file, render_template_string
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives.serialization import pkcs12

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

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Generador de certificados</title>
<style>
*{box-sizing:border-box}
body{font-family:system-ui;max-width:480px;margin:40px auto;padding:0 16px}
input,select{width:100%;padding:8px;font-size:16px}
label.c{display:block;margin:6px 0}
label.c input{width:auto}
button{padding:10px 18px;font-size:16px}
small{color:#666}
</style>
<body>
<h2>Generador de certificados</h2>
<form method=post action=/generate>
<p><label>Dominio / Common Name<br><input name=cn value=localhost required></label></p>
<p><label>Organizacion<br><input name=org value=Mi-Org></label></p>
<p><label>Dias de validez<br><input name=days type=number value=365 min=1 max=3650></label></p>
<p><label>Nombres alternativos (SAN), separados por coma<br><input name=sans placeholder="www.ejemplo.com, 192.168.1.10"></label></p>
<p><label>Tipo de clave<br>
<select name=keytype>
<option value=rsa2048>RSA 2048</option>
<option value=rsa3072>RSA 3072</option>
<option value=rsa4096>RSA 4096</option>
<option value=ec256>EC P-256</option>
<option value=ec384>EC P-384</option>
</select></label></p>
<p><label>Modo<br>
<select name=mode>
<option value=self>Autofirmado</option>
<option value=ca>CA propia + certificado firmado por ella</option>
</select></label></p>
<label class=c><input type=checkbox name=p12 value=1> Incluir archivos .p12 (Windows) y .cer (Android)</label>
<label class=c><input type=checkbox name=ios value=1> Incluir perfil iOS (.mobileconfig)</label>
<label class=c><input type=checkbox name=iosonly value=1> Descargar solo el perfil iOS (para abrirlo directo en iPhone/iPad)</label>
<label class=c><input type=checkbox name=crl value=1> Incluir CRL vacia (solo modo CA)</label>
<label class=c><input type=checkbox name=dh value=1> Incluir dhparam.pem</label>
<p><button>Generar y descargar .zip</button></p>
</form>
<p><small>Crea claves y certificados nuevos en cada peticion. No se guarda nada.</small></p>
</body>"""

PEM = serialization.Encoding.PEM
NOENC = serialization.NoEncryption()


def new_key(kind):
    if kind.startswith("ec"):
        return ec.generate_private_key(ec.SECP384R1() if kind == "ec384" else ec.SECP256R1())
    return rsa.generate_private_key(public_exponent=65537, key_size=int(kind[3:]))


def key_pem(key):
    return key.private_bytes(PEM, serialization.PrivateFormat.TraditionalOpenSSL, NOENC)


def parse_sans(text, cn):
    out, seen = [], set()
    for item in [cn] + [s.strip() for s in (text or "").split(",")]:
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


def ios_profile(cert, name):
    pid = str(uuid.uuid4()).upper()
    payload = {
        "PayloadType": "com.apple.security.root",
        "PayloadVersion": 1,
        "PayloadIdentifier": "com.certgen.cert." + pid,
        "PayloadUUID": pid,
        "PayloadDisplayName": name,
        "PayloadContent": cert.public_bytes(serialization.Encoding.DER),
    }
    pr = str(uuid.uuid4()).upper()
    return plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": "com.certgen.profile." + pr,
        "PayloadUUID": pr,
        "PayloadDisplayName": name,
        "PayloadDescription": "Instala el certificado " + name,
        "PayloadContent": [payload],
    })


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

    files = {}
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
            files["ca.mobileconfig"] = ios_profile(ca, f"{org} CA")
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
        files["cert.mobileconfig"] = ios_profile(cert, cn)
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
