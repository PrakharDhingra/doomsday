"""Per-device tokens and a self-signed TLS certificate.

python security.py token <device-hostname>   # needs DOOMSDAY_TOKEN
python security.py cert <server-LAN-IP>      # writes cert.pem and key.pem
"""

import datetime
import hashlib
import hmac
import ipaddress
import os
import sys


# Each device gets its own token, derived from the master secret.
def device_token(master, hostname):
    return hmac.new(master.encode(), hostname.encode(), hashlib.sha256).hexdigest()[:32]


# Create the self-signed certificate used for encryption.
def make_cert(ip):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "doomsday")])
    now = datetime.datetime.now(datetime.timezone.utc)
    alt = [x509.IPAddress(ipaddress.ip_address(i)) for i in {ip, "127.0.0.1"}] + [
        x509.DNSName("localhost")
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(alt), False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    with open("cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open("key.pem", "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    # Keep the private key readable only by its owner on POSIX systems.
    if os.name == "posix":
        os.chmod("key.pem", 0o600)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "token":
        master = os.environ.get("DOOMSDAY_TOKEN") or sys.exit("set DOOMSDAY_TOKEN")
        print(device_token(master, sys.argv[2]))
    elif len(sys.argv) == 3 and sys.argv[1] == "cert":
        make_cert(sys.argv[2])
        print("Wrote cert.pem and key.pem")
    else:
        sys.exit(__doc__)
