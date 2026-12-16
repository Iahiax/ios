#!/usr/bin/env python3 #pip install cryptography requests #pip install -U "cryptography>=42" #python3 -m venv ~/ios_venv
#source ~/ios_venv/bin/activate
#pip install -U cryptography requests
#python3 ios.py
"""
modular_ios_signing_audit.py — v3
  - Fixed: Decoupled test cert generation (--generate-test-cert) from real validation (--p12)
  - Added: Dynamic Apple WWDR G3 & G6 + matching Root CA detection and verification
  - Added: Pure-Python .mobileprovision plist extraction and ASN.1 validation (zero external openssl CLI dependency)
  - Fixed: Graceful exception handling for PKCS12 loading, OpenSSL 3.x legacy ciphers, and OCSP response_status
  - Added: --force flag to allow signing with expired/revoked certs during local testing
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import plistlib
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    PrivateFormat,
    pkcs12,
)
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID, ObjectIdentifier

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

APPLE_CODE_SIGNING_OID = ObjectIdentifier("1.2.840.113635.100.6.1.2")
APPLE_CODE_SIGNING_EKU = ObjectIdentifier("1.2.840.113635.100.4.1")
APPLE_CODE_SIGNING_DEV_EKU = ObjectIdentifier("1.2.840.113635.100.4.1.1")

APPLE_CA_CHAINS = {
    "G6": {
        "wwdr_file": "AppleWWDRCAG6.cer",
        "wwdr_url": "https://www.apple.com/certificateauthority/AppleWWDRCAG6.cer",
        "root_file": "AppleRootCA-G3.cer",
        "root_url": "https://www.apple.com/certificateauthority/AppleRootCA-G3.cer",
    },
    "G3": {
        "wwdr_file": "AppleWWDRCAG3.cer",
        "wwdr_url": "https://www.apple.com/certificateauthority/AppleWWDRCAG3.cer",
        "root_file": "AppleIncRootCertificate.cer",
        "root_url": "https://www.apple.com/appleca/AppleIncRootCertificate.cer",
    },
}

DEFAULT_CERT_DIR = Path.home() / "ios_certs"
DEFAULT_PASSWORD = "changeit"
DEFAULT_VALIDITY_DAYS = 3650
RSA_KEY_SIZE = 4096


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cert_not_before(cert: x509.Certificate) -> datetime.datetime:
    v = getattr(cert, "not_valid_before_utc", None)
    if v is not None:
        return v
    return cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)


def _cert_not_after(cert: x509.Certificate) -> datetime.datetime:
    v = getattr(cert, "not_valid_after_utc", None)
    if v is not None:
        return v
    return cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)


def _build_p12_encryption(password: str) -> Any:
    """Build a PKCS12 encryption object with fallback for older cryptography or OpenSSL 3.x."""
    pw = password.encode()
    try:
        return (
            PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(50000)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(pw)
        )
    except (AttributeError, ValueError):
        return BestAvailableEncryption(pw)


def _revocation_time(ocsp_resp: Any) -> Optional[datetime.datetime]:
    v = getattr(ocsp_resp, "revocation_time_utc", None)
    if v is not None:
        return v
    return getattr(ocsp_resp, "revocation_time", None)


def _extract_certs_from_mobileprovision(path: Path) -> List[x509.Certificate]:
    """Pure-Python extraction of DeveloperCertificates from a CMS-wrapped .mobileprovision file."""
    raw = path.read_bytes()
    start = raw.find(b"<?xml")
    if start == -1:
        start = raw.find(b"<plist")
    end = raw.find(b"</plist>")
    if start == -1 or end == -1:
        raise ValueError("Could not locate embedded XML plist inside .mobileprovision")

    plist_bytes = raw[start : end + len(b"</plist>")]
    plist = plistlib.loads(plist_bytes)

    certs: List[x509.Certificate] = []
    for item in plist.get("DeveloperCertificates", []):
        der = item if isinstance(item, bytes) else base64.b64decode(item)
        certs.append(x509.load_der_x509_certificate(der))
    return certs


def _safe_load_p12(
    p12_path: Path, password: str
) -> Tuple[Optional[Any], Optional[x509.Certificate], Optional[str]]:
    """Safely load a PKCS12 archive without raising unhandled exceptions."""
    if not p12_path.exists():
        return None, None, f"PKCS12 file not found: {p12_path}"
    try:
        key, cert, _cas = pkcs12.load_key_and_certificates(
            p12_path.read_bytes(), password.encode()
        )
    except ValueError as exc:
        return None, None, f"Failed to decrypt/parse PKCS12 (wrong password or corrupt file): {exc}"
    except Exception as exc:
        return None, None, f"Unexpected error loading PKCS12: {exc}"

    if cert is None:
        return key, None, "No leaf certificate found inside .p12 archive."
    return key, cert, None


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class AuditResult:
    file: Path
    anomalies: List[str] = field(default_factory=list)
    passed: bool = True

    def add(self, message: str) -> None:
        self.anomalies.append(message)
        self.passed = False


@dataclass
class ValidationReport:
    chain_ok: bool = False
    thumbprint_ok: bool = False
    expiration_ok: bool = False
    ocsp_ok: bool = False
    overall_ok: bool = False
    details: Dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# 1. Certificate generation (For local ASN.1 / structure testing only)
# ---------------------------------------------------------------------------

class CertificateGenerator:
    def __init__(
        self,
        output_dir: Path,
        password: str = DEFAULT_PASSWORD,
        validity_days: int = DEFAULT_VALIDITY_DAYS,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.password = password
        self.validity_days = validity_days

    def generate(
        self, common_name: str = "iPhone Developer: Test User"
    ) -> Tuple[Path, Path, Path]:
        self.output_dir.mkdir(parents=True, exist_ok=True)

        key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
        cert = self._build_certificate(key, common_name)

        key_path = self.output_dir / "test_selfsigned.key"
        cert_path = self.output_dir / "test_selfsigned.crt"
        p12_path = self.output_dir / "test_selfsigned.p12"

        key_path.write_bytes(
            key.private_bytes(
                encoding=Encoding.PEM,
                format=PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(Encoding.PEM))

        encryption = _build_p12_encryption(self.password)
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=b"Test Self-Signed Code Signing",
            key=key,
            cert=cert,
            cas=None,
            encryption_algorithm=encryption,
        )
        p12_path.write_bytes(p12_bytes)

        return key_path, cert_path, p12_path

    def _build_certificate(
        self, key: rsa.RSAPrivateKey, common_name: str
    ) -> x509.Certificate:
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Organization"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "TEAMID1234"),
                x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            ]
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = now - datetime.timedelta(days=1)
        not_after = now + datetime.timedelta(days=self.validity_days)

        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [APPLE_CODE_SIGNING_EKU, APPLE_CODE_SIGNING_DEV_EKU]
                ),
                critical=False,
            )
            .add_extension(
                x509.UnrecognizedExtension(APPLE_CODE_SIGNING_OID, b"\x05\x00"),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityInformationAccess(
                    [
                        x509.AccessDescription(
                            x509.oid.AuthorityInformationAccessOID.OCSP,
                            x509.UniformResourceIdentifier(
                                "http://ocsp.apple.com/ocsp03-wwdr"
                            ),
                        )
                    ]
                ),
                critical=False,
            )
            .add_extension(
                x509.CRLDistributionPoints(
                    [
                        x509.DistributionPoint(
                            full_name=[
                                x509.UniformResourceIdentifier(
                                    "http://crl.apple.com/wwdr.crl"
                                )
                            ],
                            relative_name=None,
                            reasons=None,
                            crl_issuer=None,
                        )
                    ]
                ),
                critical=False,
            )
        )

        return builder.sign(private_key=key, algorithm=hashes.SHA256())


# ---------------------------------------------------------------------------
# 2. ASN.1 / CoreTrust structural auditor (Pure Python)
# ---------------------------------------------------------------------------

class ASN1CoreTrustAuditor:
    def audit_file(self, path: Path, password: Optional[str] = None) -> AuditResult:
        result = AuditResult(file=path)
        try:
            certs = self._load_certificates(path, password)
        except Exception as exc:
            result.add(f"Failed to load certificates: {exc}")
            return result

        if not certs:
            result.add("No certificates found in file.")
            return result

        for cert in certs:
            self._audit_certificate(cert, result)
        return result

    def audit_directory(
        self, directory: Path, password: Optional[str] = None
    ) -> List[AuditResult]:
        results: List[AuditResult] = []
        if not Path(directory).exists():
            return results
        for path in sorted(Path(directory).rglob("*")):
            if path.is_file() and path.suffix.lower() in {
                ".p12", ".pfx", ".cer", ".crt", ".pem", ".mobileprovision", ".prov"
            }:
                results.append(self.audit_file(path, password))
        return results

    def _load_certificates(
        self, path: Path, password: Optional[str]
    ) -> List[x509.Certificate]:
        suffix = path.suffix.lower()
        if suffix in {".p12", ".pfx"}:
            _key, cert, err = _safe_load_p12(path, password or DEFAULT_PASSWORD)
            if err:
                raise ValueError(err)
            return [cert] if cert else []
        if suffix in {".cer", ".crt"}:
            data = path.read_bytes()
            try:
                return [x509.load_der_x509_certificate(data)]
            except ValueError:
                return [x509.load_pem_x509_certificate(data)]
        if suffix == ".pem":
            return self._split_pem_certs(path.read_bytes())
        if suffix in {".mobileprovision", ".prov"}:
            return _extract_certs_from_mobileprovision(path)
        return []

    @staticmethod
    def _split_pem_certs(data: bytes) -> List[x509.Certificate]:
        certs: List[x509.Certificate] = []
        marker = b"-----END CERTIFICATE-----"
        for chunk in data.split(marker):
            if b"-----BEGIN CERTIFICATE-----" in chunk:
                pem = chunk + marker
                try:
                    certs.append(x509.load_pem_x509_certificate(pem))
                except ValueError:
                    continue
        return certs

    def _audit_certificate(self, cert: x509.Certificate, result: AuditResult) -> None:
        if cert.version != x509.Version.v3:
            result.add(f"Certificate version is {cert.version}, expected v3.")

        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca:
                result.add("BasicConstraints CA flag is True.")
        except x509.ExtensionNotFound:
            result.add("BasicConstraints extension is missing.")

        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if not ku.digital_signature:
                result.add("KeyUsage does not include digitalSignature.")
        except x509.ExtensionNotFound:
            result.add("KeyUsage extension is missing.")

        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            oids = {oid.dotted_string for oid in eku}
            if not (
                APPLE_CODE_SIGNING_EKU.dotted_string in oids
                or APPLE_CODE_SIGNING_DEV_EKU.dotted_string in oids
            ):
                result.add("ExtendedKeyUsage lacks Apple code-signing OID.")
        except x509.ExtensionNotFound:
            result.add("ExtendedKeyUsage extension is missing.")

        try:
            cert.extensions.get_extension_for_oid(APPLE_CODE_SIGNING_OID)
        except x509.ExtensionNotFound:
            result.add(
                f"Required Apple OID {APPLE_CODE_SIGNING_OID.dotted_string} is missing."
            )

        try:
            cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        except x509.ExtensionNotFound:
            result.add("AuthorityKeyIdentifier extension is missing.")

        try:
            cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        except x509.ExtensionNotFound:
            result.add("SubjectKeyIdentifier extension is missing.")

        try:
            aia = cert.extensions.get_extension_for_class(
                x509.AuthorityInformationAccess
            ).value
            ocsp_urls = [
                d.access_location.value for d in aia
                if d.access_method == x509.oid.AuthorityInformationAccessOID.OCSP
            ]
            if not ocsp_urls:
                result.add("AuthorityInformationAccess lacks an OCSP URL.")
        except x509.ExtensionNotFound:
            result.add("AuthorityInformationAccess extension is missing.")

        try:
            cert.extensions.get_extension_for_class(x509.CRLDistributionPoints)
        except x509.ExtensionNotFound:
            result.add("CRLDistributionPoints extension is missing.")

        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = _cert_not_before(cert)
        not_after = _cert_not_after(cert)
        if now < not_before:
            result.add(f"Certificate is not yet valid (not before {not_before}).")
        if now > not_after:
            result.add(f"Certificate has expired (not after {not_after}).")

        sig_alg = cert.signature_algorithm_oid.dotted_string
        if sig_alg in {"1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4"}:
            result.add(f"Weak signature algorithm: {cert.signature_algorithm_oid._name}.")

        if cert.serial_number <= 0:
            result.add("Certificate serial number is not positive.")

        if cert.issuer == cert.subject:
            result.add("Certificate is self-signed (not chained to Apple WWDR).")

        # Pure-Python DER round-trip check
        try:
            der_bytes = cert.public_bytes(Encoding.DER)
            x509.load_der_x509_certificate(der_bytes)
        except Exception as exc:
            result.add(f"ASN.1 DER round-trip check failed: {exc}")


# ---------------------------------------------------------------------------
# 3. Strict iOS validation (Dynamic WWDR G3 / G6)
# ---------------------------------------------------------------------------

class AppleChainValidator:
    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        self.cache_dir = Path(cache_dir or tempfile.gettempdir()) / "apple_ca_cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _detect_wwdr_generation(leaf: x509.Certificate) -> str:
        issuer_cn_attrs = leaf.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        cn = issuer_cn_attrs[0].value if issuer_cn_attrs else ""
        if "G3" in cn:
            return "G3"
        return "G6"

    def get_issuer_wwdr(self, leaf: x509.Certificate) -> Tuple[str, x509.Certificate]:
        gen = self._detect_wwdr_generation(leaf)
        chain_info = APPLE_CA_CHAINS[gen]
        wwdr = self._load_or_download(chain_info["wwdr_file"], chain_info["wwdr_url"])
        return gen, wwdr

    def validate(self, leaf: x509.Certificate) -> Tuple[bool, Dict[str, Any]]:
        details: Dict[str, Any] = {}
        gen = self._detect_wwdr_generation(leaf)
        chain_info = APPLE_CA_CHAINS[gen]
        details["detected_wwdr_generation"] = gen

        try:
            wwdr = self._load_or_download(chain_info["wwdr_file"], chain_info["wwdr_url"])
            root = self._load_or_download(chain_info["root_file"], chain_info["root_url"])
        except Exception as exc:
            return False, {**details, "error": f"Failed to load Apple CA certificates: {exc}"}

        if leaf.issuer != wwdr.subject:
            return False, {
                **details,
                "error": f"Leaf issuer does not match Apple WWDR {gen} subject.",
                "leaf_issuer": str(leaf.issuer),
                "wwdr_subject": str(wwdr.subject),
            }
        if wwdr.issuer != root.subject:
            return False, {
                **details,
                "error": f"WWDR {gen} issuer does not match Apple Root CA subject.",
                "wwdr_issuer": str(wwdr.issuer),
                "root_subject": str(root.subject),
            }

        if not self._verify(leaf, wwdr):
            return False, {**details, "error": f"Leaf signature is not verified by WWDR {gen}."}
        if not self._verify(wwdr, root):
            return False, {**details, "error": f"WWDR {gen} signature is not verified by Apple Root CA."}

        details.update(
            wwdr_subject=str(wwdr.subject),
            root_subject=str(root.subject),
            chain_length=3,
        )
        return True, details

    @staticmethod
    def _verify(child: x509.Certificate, issuer: x509.Certificate) -> bool:
        try:
            child.verify_directly_issued_by(issuer)
            return True
        except AttributeError:
            pass
        except Exception:
            return False
        try:
            issuer.public_key().verify(
                child.signature,
                child.tbs_certificate_bytes,
                padding.PKCS1v15(),
                child.signature_hash_algorithm,
            )
            return True
        except Exception:
            return False

    def _load_or_download(self, filename: str, url: str) -> x509.Certificate:
        path = self.cache_dir / filename
        if path.exists():
            data = path.read_bytes()
        else:
            resp = requests.get(url, timeout=30)
            resp.raise_for_status()
            data = resp.content
            path.write_bytes(data)
        return x509.load_der_x509_certificate(data)


class MobileProvisionMatcher:
    def match(
        self, leaf_cert: x509.Certificate, mobileprovision_path: Path
    ) -> Tuple[bool, Dict[str, Any]]:
        details: Dict[str, Any] = {}
        try:
            profile_certs = _extract_certs_from_mobileprovision(mobileprovision_path)
        except Exception as exc:
            return False, {"error": f"Failed to parse .mobileprovision: {exc}"}

        if not profile_certs:
            return False, {"error": "No DeveloperCertificates found in .mobileprovision"}

        p12_sha1 = leaf_cert.fingerprint(hashes.SHA1()).hex()
        p12_sha256 = leaf_cert.fingerprint(hashes.SHA256()).hex()
        details.update(p12_sha1=p12_sha1, p12_sha256=p12_sha256)

        for idx, cert in enumerate(profile_certs):
            if (
                cert.fingerprint(hashes.SHA1()).hex() == p12_sha1
                and cert.fingerprint(hashes.SHA256()).hex() == p12_sha256
            ):
                details["matched_profile_index"] = idx
                return True, details

        details["profile_sha1s"] = [
            c.fingerprint(hashes.SHA1()).hex() for c in profile_certs
        ]
        return False, {**details, "error": "Certificate thumbprint does not match .mobileprovision"}


class ExpirationChecker:
    def check(self, cert: x509.Certificate) -> Tuple[bool, Dict[str, Any]]:
        now = datetime.datetime.now(datetime.timezone.utc)
        not_before = _cert_not_before(cert)
        not_after = _cert_not_after(cert)

        details = {
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "now": now.isoformat(),
            "days_remaining": (not_after - now).days,
        }
        if now < not_before:
            return False, {**details, "error": "Certificate is not yet valid."}
        if now > not_after:
            return False, {**details, "error": "Certificate has expired."}
        return True, details


class AppleOCSPChecker:
    def __init__(self, timeout: int = 15) -> None:
        self.timeout = timeout

    def check(
        self, leaf: x509.Certificate, issuer: x509.Certificate
    ) -> Tuple[bool, Dict[str, Any]]:
        details: Dict[str, Any] = {}
        try:
            aia = leaf.extensions.get_extension_for_class(
                x509.AuthorityInformationAccess
            ).value
            ocsp_urls = [
                d.access_location.value for d in aia
                if d.access_method == x509.oid.AuthorityInformationAccessOID.OCSP
            ]
        except x509.ExtensionNotFound:
            return False, {"error": "No AuthorityInformationAccess extension found."}

        if not ocsp_urls:
            return False, {"error": "No OCSP URL found in AIA."}

        ocsp_url = ocsp_urls[0]
        details["ocsp_url"] = ocsp_url

        builder = ocsp.OCSPRequestBuilder()
        builder = builder.add_certificate(leaf, issuer, hashes.SHA256())
        request = builder.build()
        request_der = request.public_bytes(Encoding.DER)

        try:
            resp = requests.post(
                ocsp_url,
                data=request_der,
                headers={"Content-Type": "application/ocsp-request"},
                timeout=self.timeout,
            )
            resp.raise_for_status()
        except requests.RequestException as exc:
            return False, {"error": f"OCSP HTTP request failed: {exc}", "ocsp_url": ocsp_url}

        try:
            ocsp_response = ocsp.load_der_ocsp_response(resp.content)
        except Exception as exc:
            return False, {"error": f"Failed to parse OCSP response: {exc}", "ocsp_url": ocsp_url}

        resp_status = ocsp_response.response_status
        details["response_status"] = resp_status.name
        if resp_status != ocsp.OCSPResponseStatus.SUCCESSFUL:
            return False, {
                **details,
                "error": f"OCSP responder returned non-successful status: {resp_status.name}",
            }

        status = ocsp_response.certificate_status
        details["ocsp_status"] = status.name

        if status == ocsp.OCSPCertStatus.GOOD:
            return True, details
        if status == ocsp.OCSPCertStatus.REVOKED:
            rt = _revocation_time(ocsp_response)
            details["revocation_time"] = rt.isoformat() if rt else None
            details["revocation_reason"] = (
                ocsp_response.revocation_reason.name
                if ocsp_response.revocation_reason else None
            )
            return False, {**details, "error": "Certificate is REVOKED."}
        return False, {**details, "error": f"OCSP status is {status.name}."}


class StrictIOSValidator:
    def __init__(self) -> None:
        self.chain_validator = AppleChainValidator()
        self.thumbprint_matcher = MobileProvisionMatcher()
        self.expiration_checker = ExpirationChecker()
        self.ocsp_checker = AppleOCSPChecker()

    def validate(
        self,
        p12_path: Path,
        mobileprovision_path: Path,
        password: str = DEFAULT_PASSWORD,
    ) -> ValidationReport:
        report = ValidationReport()

        _key, leaf_cert, err = _safe_load_p12(p12_path, password)
        if err or leaf_cert is None:
            report.details["load_error"] = err or "Unknown PKCS12 error"
            return report

        report.chain_ok, report.details["chain"] = self.chain_validator.validate(leaf_cert)
        report.thumbprint_ok, report.details["thumbprint"] = self.thumbprint_matcher.match(
            leaf_cert, mobileprovision_path
        )
        report.expiration_ok, report.details["expiration"] = self.expiration_checker.check(leaf_cert)

        # Fetch matching WWDR (G3 or G6) for OCSP verification
        try:
            _gen, wwdr = self.chain_validator.get_issuer_wwdr(leaf_cert)
            report.ocsp_ok, report.details["ocsp"] = self.ocsp_checker.check(leaf_cert, wwdr)
        except Exception as exc:
            report.ocsp_ok = False
            report.details["ocsp"] = {"error": f"OCSP check failed: {exc}"}

        report.overall_ok = all(
            [report.chain_ok, report.thumbprint_ok, report.expiration_ok, report.ocsp_ok]
        )
        return report


# ---------------------------------------------------------------------------
# 4. IPA signing
# ---------------------------------------------------------------------------

class ZsignIPASigner:
    def __init__(self, zsign_bin: str = "zsign") -> None:
        self.zsign_bin = zsign_bin

    def is_available(self) -> bool:
        return shutil.which(self.zsign_bin) is not None

    def sign(
        self,
        input_ipa: Path,
        output_ipa: Path,
        p12_path: Path,
        mobileprovision_path: Path,
        password: str = DEFAULT_PASSWORD,
    ) -> Tuple[bool, str]:
        if not self.is_available():
            return False, "zsign binary not found in PATH."
        if not input_ipa.exists():
            return False, f"Input IPA not found: {input_ipa}"
        cmd = [
            self.zsign_bin, "-k", str(p12_path), "-p", password,
            "-m", str(mobileprovision_path), "-o", str(output_ipa),
            "-z", "9", str(input_ipa),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except Exception as exc:
            return False, f"Failed to execute zsign: {exc}"
        if proc.returncode != 0:
            return False, f"zsign failed: {proc.stderr.strip() or proc.stdout.strip()}"
        return True, proc.stdout.strip()


# ---------------------------------------------------------------------------
# 5. Orchestration
# ---------------------------------------------------------------------------

def print_audit_results(results: Sequence[AuditResult]) -> None:
    print("\n" + "=" * 72)
    print("ASN.1 / CoreTrust Structural Audit")
    print("=" * 72)
    if not results:
        print("  No certificate files found to audit.")
        return
    for r in results:
        print(f"\n[{'PASS' if r.passed else 'FAIL'}] {r.file}")
        for a in r.anomalies:
            print(f"    - {a}")


def print_validation_report(report: ValidationReport) -> None:
    print("\n" + "=" * 72)
    print("Strict iOS Validation Report")
    print("=" * 72)
    print(f"  WWDR chain valid       : {report.chain_ok}")
    print(f"  Thumbprints match      : {report.thumbprint_ok}")
    print(f"  Certificate not expired: {report.expiration_ok}")
    print(f"  OCSP not revoked       : {report.ocsp_ok}")
    print(f"  OVERALL                : {report.overall_ok}")
    print("\nDetails:")
    print(json.dumps(report.details, indent=2, default=str))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--generate-test-cert",
        action="store_true",
        help="Generate a self-signed test certificate in --cert-dir for structural auditing",
    )
    parser.add_argument("--cert-dir", type=Path, default=DEFAULT_CERT_DIR)
    parser.add_argument("--p12", type=Path, help="Path to an existing Apple .p12 certificate")
    parser.add_argument("--password", default=DEFAULT_PASSWORD, help="Password for the .p12 file")
    parser.add_argument("--validity-days", type=int, default=DEFAULT_VALIDITY_DAYS)
    parser.add_argument("--common-name", default="iPhone Developer: Test User")
    parser.add_argument("--mobileprovision", type=Path, help="Path to .mobileprovision file")
    parser.add_argument("--ipa", type=Path, help="Path to input .ipa file to sign")
    parser.add_argument("--output-ipa", type=Path, help="Path for signed output .ipa")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Proceed with IPA signing even if validation fails (e.g., expired cert testing)",
    )
    args = parser.parse_args()

    # Step 1: Optional self-signed test certificate generation
    if args.generate_test_cert:
        print("==> Generating 4096-bit RSA self-signed test certificate ...")
        key_path, cert_path, test_p12 = CertificateGenerator(
            output_dir=args.cert_dir,
            password=args.password,
            validity_days=args.validity_days,
        ).generate(args.common_name)
        print(f"    Key : {key_path}\n    Cert: {cert_path}\n    P12 : {test_p12}")

    # Step 2: Structural Audit (on --p12 if given, otherwise on --cert-dir)
    auditor = ASN1CoreTrustAuditor()
    if args.p12:
        print(f"\n==> Auditing target .p12: {args.p12}")
        audit_results = [auditor.audit_file(args.p12, args.password)]
    else:
        print(f"\n==> Auditing certificate directory: {args.cert_dir}")
        audit_results = auditor.audit_directory(args.cert_dir, args.password)
    print_audit_results(audit_results)

    if not args.p12:
        print("\n[!] No --p12 provided; skipping Apple chain validation & IPA signing.")
        return 0

    if not args.mobileprovision:
        print("\n[!] No --mobileprovision provided; skipping validation & IPA signing.")
        return 0

    # Step 3: Strict Apple iOS Validation
    print("\n==> Running strict iOS validation pipeline ...")
    report = StrictIOSValidator().validate(
        args.p12, args.mobileprovision, args.password
    )
    print_validation_report(report)

    if not report.overall_ok and not args.force:
        print("\n[!] Validation failed; refusing to sign IPA. (Use --force to override)")
        return 1

    if not report.overall_ok and args.force:
        print("\n[!] Validation failed, but --force is active; continuing to IPA signing...")

    # Step 4: IPA Signing
    if not args.ipa:
        print("\n[!] Validation step complete, but no --ipa provided; skipping signing.")
        return 0

    output_ipa = args.output_ipa or args.ipa.with_suffix(".signed.ipa")
    print(f"\n==> Signing IPA: {args.ipa} -> {output_ipa}")
    ok, msg = ZsignIPASigner().sign(
        input_ipa=args.ipa,
        output_ipa=output_ipa,
        p12_path=args.p12,
        mobileprovision_path=args.mobileprovision,
        password=args.password,
    )
    print(f"    {'OK' if ok else 'FAIL'}: {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
