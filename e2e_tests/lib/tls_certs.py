"""Ephemeral OpenSSL RSA-2048 PKCS#8 X.509 v3 CA/server/client/untrusted bundle generator."""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Optional, Sequence

from .config import discover_non_loopback_ip


@dataclass
class CertBundle:
    """Paths and helpers for an ephemeral OpenSSL TLS/mTLS certificate bundle."""

    tls_dir: str
    ca_cert: str
    ca_key: str
    server_cert: str
    server_key: str
    client_cert: str
    client_key: str
    untrusted_dir: str
    untrusted_ca_cert: str
    untrusted_server_cert: str
    untrusted_server_key: str
    untrusted_client_cert: str
    untrusted_client_key: str
    san_ips: tuple[str, ...]
    san_dns: tuple[str, ...]
    _owned_tmpdir: Optional[str] = None

    def make_server_ssl_context(
        self,
        *,
        mtls: bool = False,
        alpn_protocols: Optional[Sequence[str]] = None,
        untrusted: bool = False,
    ) -> ssl.SSLContext:
        """Create a TLS server SSLContext (optionally enforcing mTLS and ALPN)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if untrusted:
            ctx.load_cert_chain(self.untrusted_server_cert, self.untrusted_server_key)
        else:
            ctx.load_cert_chain(self.server_cert, self.server_key)
        if mtls:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=self.ca_cert)
        if alpn_protocols:
            ctx.set_alpn_protocols(list(alpn_protocols))
        return ctx

    def make_client_ssl_context(
        self,
        *,
        mtls: bool = False,
        verify: bool = True,
        alpn_protocols: Optional[Sequence[str]] = None,
        untrusted_ca: bool = False,
        untrusted_client: bool = False,
    ) -> ssl.SSLContext:
        """Create a TLS client SSLContext for harness self-tests and proxy probes."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if verify:
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(
                cafile=self.untrusted_ca_cert if untrusted_ca else self.ca_cert
            )
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if mtls:
            if untrusted_client:
                ctx.load_cert_chain(self.untrusted_client_cert, self.untrusted_client_key)
            else:
                ctx.load_cert_chain(self.client_cert, self.client_key)
        if alpn_protocols:
            ctx.set_alpn_protocols(list(alpn_protocols))
        return ctx

    def cleanup(self) -> None:
        if self._owned_tmpdir and os.path.isdir(self._owned_tmpdir):
            shutil.rmtree(self._owned_tmpdir, ignore_errors=True)
            self._owned_tmpdir = None

    def __enter__(self) -> "CertBundle":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.cleanup()


def _run_openssl(args: Sequence[str], openssl_bin: str = "openssl") -> None:
    res = subprocess.run(
        [openssl_bin, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed (rc={res.returncode}):\n{res.stderr}"
        )


def _generate_pki_into(
    target_dir: str,
    *,
    ca_cn: str,
    san_ips: Sequence[str],
    san_dns: Sequence[str],
    openssl_bin: str = "openssl",
) -> tuple[str, str, str, str, str, str]:
    os.makedirs(target_dir, exist_ok=True)
    ca_key = os.path.join(target_dir, "ca.key")
    ca_cert = os.path.join(target_dir, "ca.pem")
    ca_ext = os.path.join(target_dir, "ca.ext")
    srv_key = os.path.join(target_dir, "server.key")
    srv_csr = os.path.join(target_dir, "server.csr")
    srv_cert = os.path.join(target_dir, "server.pem")
    srv_ext = os.path.join(target_dir, "server.ext")
    cli_key = os.path.join(target_dir, "client.key")
    cli_csr = os.path.join(target_dir, "client.csr")
    cli_cert = os.path.join(target_dir, "client.pem")
    cli_ext = os.path.join(target_dir, "client.ext")

    with open(ca_ext, "w", encoding="utf-8") as fh:
        fh.write(
            "[v3_ca]\n"
            "basicConstraints = critical, CA:TRUE\n"
            "keyUsage = critical, keyCertSign, cRLSign\n"
            "subjectKeyIdentifier = hash\n"
        )

    san_entries = [f"DNS:{d}" for d in san_dns] + [f"IP:{ip}" for ip in san_ips]
    san_line = ", ".join(san_entries)

    with open(srv_ext, "w", encoding="utf-8") as fh:
        fh.write(
            "basicConstraints = CA:FALSE\n"
            "keyUsage = critical, digitalSignature, keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
            f"subjectAltName = {san_line}\n"
        )

    with open(cli_ext, "w", encoding="utf-8") as fh:
        fh.write(
            "basicConstraints = CA:FALSE\n"
            "keyUsage = critical, digitalSignature\n"
            "extendedKeyUsage = clientAuth\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
            "subjectAltName = DNS:client.localhost\n"
        )

    # 1. CA key (RSA-2048 PKCS#8) & self-signed X.509 v3 cert
    _run_openssl(
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", ca_key],
        openssl_bin,
    )
    _run_openssl(
        [
            "req", "-x509", "-new", "-nodes",
            "-key", ca_key,
            "-sha256", "-days", "2",
            "-subj", f"/CN={ca_cn}",
            "-extensions", "v3_ca",
            "-config", ca_ext,
            "-out", ca_cert,
        ],
        openssl_bin,
    )

    # 2. Server key, CSR & cert
    _run_openssl(
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", srv_key],
        openssl_bin,
    )
    _run_openssl(
        ["req", "-new", "-key", srv_key, "-subj", "/CN=localhost", "-out", srv_csr],
        openssl_bin,
    )
    _run_openssl(
        [
            "x509", "-req",
            "-in", srv_csr,
            "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
            "-out", srv_cert,
            "-days", "2", "-sha256",
            "-extfile", srv_ext,
        ],
        openssl_bin,
    )

    # 3. Client key, CSR & cert
    _run_openssl(
        ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", cli_key],
        openssl_bin,
    )
    _run_openssl(
        ["req", "-new", "-key", cli_key, "-subj", "/CN=client.localhost", "-out", cli_csr],
        openssl_bin,
    )
    _run_openssl(
        [
            "x509", "-req",
            "-in", cli_csr,
            "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial",
            "-out", cli_cert,
            "-days", "2", "-sha256",
            "-extfile", cli_ext,
        ],
        openssl_bin,
    )

    return ca_cert, ca_key, srv_cert, srv_key, cli_cert, cli_key


def generate_cert_bundle(
    tmpdir: Optional[str] = None,
    *,
    extra_ips: Sequence[str] = (),
    extra_dns: Sequence[str] = (),
    include_untrusted: bool = True,
    openssl_bin: str = "openssl",
) -> CertBundle:
    """Generate an ephemeral RSA-2048 PKCS#8 X.509 v3 PKI bundle compatible with Go, rustls, and OpenSSL."""
    owned: Optional[str] = None
    if tmpdir is None:
        owned = tempfile.mkdtemp(prefix="ssr_e2e_certs_")
        base_dir = owned
    else:
        base_dir = tmpdir
        os.makedirs(base_dir, exist_ok=True)

    ips: list[str] = ["127.0.0.1", "127.0.0.2", "::1"]
    non_lo = discover_non_loopback_ip()
    if non_lo and non_lo not in ips:
        ips.append(non_lo)
    for ip in extra_ips:
        if ip and ip not in ips:
            ips.append(ip)

    dns_list: list[str] = ["localhost", "ssr.server"]
    for d in extra_dns:
        if d and d not in dns_list:
            dns_list.append(d)

    tls_dir = os.path.join(base_dir, "tls")
    untrusted_dir = os.path.join(base_dir, "untrusted_tls")

    try:
        ca_cert, ca_key, srv_cert, srv_key, cli_cert, cli_key = _generate_pki_into(
            tls_dir,
            ca_cn="SSR-E2E-Test-CA",
            san_ips=ips,
            san_dns=dns_list,
            openssl_bin=openssl_bin,
        )
        if include_untrusted:
            u_ca, _, u_srv, u_srv_key, u_cli, u_cli_key = _generate_pki_into(
                untrusted_dir,
                ca_cn="SSR-E2E-Untrusted-CA",
                san_ips=ips,
                san_dns=dns_list,
                openssl_bin=openssl_bin,
            )
        else:
            u_ca = u_srv = u_srv_key = u_cli = u_cli_key = ""

        return CertBundle(
            tls_dir=tls_dir,
            ca_cert=ca_cert,
            ca_key=ca_key,
            server_cert=srv_cert,
            server_key=srv_key,
            client_cert=cli_cert,
            client_key=cli_key,
            untrusted_dir=untrusted_dir,
            untrusted_ca_cert=u_ca,
            untrusted_server_cert=u_srv,
            untrusted_server_key=u_srv_key,
            untrusted_client_cert=u_cli,
            untrusted_client_key=u_cli_key,
            san_ips=tuple(ips),
            san_dns=tuple(dns_list),
            _owned_tmpdir=owned,
        )
    except Exception:
        if owned:
            shutil.rmtree(owned, ignore_errors=True)
        raise
