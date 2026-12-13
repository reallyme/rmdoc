# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Create deterministic synthetic certificates with an exact ISO subdivision.

The known private scalars are deliberately public test material. These fixtures
cannot establish government authorization or be installed in production trust.
"""

from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DIRECTORY = Path(__file__).resolve().parents[1] / "vectors/issuer-trust"


def subdivision(name: x509.Name) -> x509.Name:
    """Retain actual Name attribute encodings while selecting the test jurisdiction."""
    return x509.Name([
        x509.RelativeDistinguishedName([
            x509.NameAttribute(attribute.oid, "US-UT")
            if attribute.oid == x509.NameOID.STATE_OR_PROVINCE_NAME else attribute
            for attribute in rdn
        ]) for rdn in name.rdns
    ])


def create(source: str, output: str, curve: ec.EllipticCurve, scalar: int) -> None:
    """Reuse the retained field/profile fixture, with independently re-signed Names."""
    original = x509.load_der_x509_certificate((DIRECTORY / source).read_bytes())
    issuer = ec.derive_private_key(1, ec.SECP256R1())
    subject = ec.derive_private_key(scalar, curve)
    builder = (x509.CertificateBuilder()
               .subject_name(subdivision(original.subject))
               .issuer_name(subdivision(original.issuer))
               .public_key(subject.public_key())
               .serial_number(original.serial_number)
               .not_valid_before(original.not_valid_before_utc)
               .not_valid_after(original.not_valid_after_utc))
    for extension in original.extensions:
        builder = builder.add_extension(extension.value, extension.critical)
    certificate = builder.sign(issuer, hashes.SHA256(), ecdsa_deterministic=True)
    (DIRECTORY / output).write_bytes(certificate.public_bytes(serialization.Encoding.DER))


if __name__ == "__main__":
    create("profile-root.der", "deployment-root.der", ec.SECP256R1(), 1)
    create("leaf.der", "deployment-leaf-p256.der", ec.SECP256R1(), 2)
    create("leaf-p384.der", "deployment-leaf-p384.der", ec.SECP384R1(), 2)
    create("leaf-p521.der", "deployment-leaf-p521.der", ec.SECP521R1(), 2)
