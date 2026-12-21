"""Issue a LAN leaf for the console from the deployment CA in the data dir."""
import datetime, ipaddress, sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

data, host = Path(sys.argv[1]), sys.argv[2]
name = host.split(":")[0]
ca_cert = x509.load_pem_x509_certificate((data / "ca.crt").read_bytes())
ca_key = serialization.load_pem_private_key((data / "ca.key").read_bytes(), password=None)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
now = datetime.datetime.now(datetime.timezone.utc)
san = [x509.DNSName(name)]
try:
    san.append(x509.IPAddress(ipaddress.ip_address(name)))
except ValueError:
    pass
cert = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256()))
(data / "lan.key").write_bytes(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption()))
(data / "lan.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
