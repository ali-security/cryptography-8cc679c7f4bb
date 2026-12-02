# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

import datetime
import os
import subprocess
import sys
import textwrap

import pytest

from cryptography import x509
from cryptography.exceptions import InternalError
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.bindings.openssl.binding import (
    Binding,
    _openssl_assert,
    _verify_package_version,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# S/MIME multipart/signed message whose PKCS#7 SignedData carries an empty
# digestAlgorithms SET (OpenSSL's test/smime-eml/pkcs7-empty-digest-set.eml).
_PKCS7_EMPTY_DIGEST_SET_SMIME = (
    b"MIME-Version: 1.0\n"
    b'Content-Type: multipart/signed; protocol="application/x-pkcs7-'
    b'signature"; micalg="sha-256"; '
    b'boundary="----E0314CC5D732C92AE2D7A3BACDCDCFCE"\n'
    b"\n"
    b"This is an S/MIME signed message\n"
    b"\n"
    b"------E0314CC5D732C92AE2D7A3BACDCDCFCE\n"
    b"This is the content to be signed.\n"
    b"\n"
    b"------E0314CC5D732C92AE2D7A3BACDCDCFCE\n"
    b'Content-Type: application/x-pkcs7-signature; name="smime.p7s"\n'
    b"Content-Transfer-Encoding: base64\n"
    b'Content-Disposition: attachment; filename="smime.p7s"\n'
    b"\n"
    b"MIIFWgYJKoZIhvcNAQcCoIIFSzCCBUcCAQExADALBgkqhkiG9w0BBwGgggLuMIIC\n"
    b"6jCCAdKgAwIBAgIUL5E46FxyhsT7C3G1NS27OtR7XAowDQYJKoZIhvcNAQELBQAw\n"
    b"FTETMBEGA1UEAwwKUG9DIFNpZ25lcjAeFw0yNjA1MDgxMDIwNDhaFw0yNzA1MDgx\n"
    b"MDIwNDhaMBUxEzARBgNVBAMMClBvQyBTaWduZXIwggEiMA0GCSqGSIb3DQEBAQUA\n"
    b"A4IBDwAwggEKAoIBAQDSSu/gupmIlclvmTMHiqOrCqmB8NRTjAMoI//MPJrnFXYp\n"
    b"FjDPMk7Y/kCcHztudaIvADkowaFtOm4oMinQFhjwCNCo5K5WrrlAitnpcd5QH2nA\n"
    b"iVZXjjohQUJEd7n33AGqTwo5EGaCK+alAZL7tA7bdhNi/aZ33L3bUNYqoHbXiNsE\n"
    b"u1tj8frLfIjduOt0TMPSOrrFjjEsrL3T3tg+HmxpalDHz7E6o9zJu0wlk8bcR2Xk\n"
    b"mpX8RdYCu7K9m39N1F2WKa9WJh24NQLpWRfwD213jaIFK2EXy/XHePDUeiMYtVOV\n"
    b"oovCSmY7OqowupA7J+4dcsnRjFqgZECctHhAfk+PAgMBAAGjMjAwMB0GA1UdDgQW\n"
    b"BBRZlupXNYq4fny0SE76sr/CdQ2DUTAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3\n"
    b"DQEBCwUAA4IBAQANOlttTWVz620JNTrPzhiR4x9+5UiF4GSqv8BRJQFj3Xh7fsUp\n"
    b"+3GDs9M27f4FVh3utJsjt7Sa9ZWLpBVdgjGBwGLAtPsoYMjhnUgZTUvwEk5+aXyv\n"
    b"zJxn4I7mMbDhlNCMHcVtGdtA+2UOEuvdGfuEilpzPsV8DzM1K3xU5bSWoo0BRFKK\n"
    b"srHkyEfxCFPAQOcX80ZbMO6zdcXeJjC6mQXGqy2aqeQob0vuSZJ7QHZBlRjY5YHR\n"
    b"wWlIqG8G3Eist16iTqdX2PQFZT1/QAEQ/LnXARTUUjUroccdci8YNASoeHDpcjRL\n"
    b"MBrN+QBNZVt5qLhDogwZb2ZwqKfZ8Aqg3oAkMYICPzCCAjsCAQEwLTAVMRMwEQYD\n"
    b"VQQDDApQb0MgU2lnbmVyAhQvkTjoXHKGxPsLcbU1Lbs61HtcCjANBglghkgBZQME\n"
    b"AgEFAKCB5DAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJBTEP\n"
    b"Fw0yNjA1MDgxMDIwNDhaMC8GCSqGSIb3DQEJBDEiBCAvyoHfycLqb8UzVPizy1uA\n"
    b"o3h7tza3HebeiJaSnpIJHzB5BgkqhkiG9w0BCQ8xbDBqMAsGCWCGSAFlAwQBKjAL\n"
    b"BglghkgBZQMEARYwCwYJYIZIAWUDBAECMAoGCCqGSIb3DQMHMA4GCCqGSIb3DQMC\n"
    b"AgIAgDANBggqhkiG9w0DAgIBQDAHBgUrDgMCBzANBggqhkiG9w0DAgIBKDANBgkq\n"
    b"hkiG9w0BAQEFAASCAQBIpl7U2j4YiU1vdZHyx2dCK41ZahtTVOB4RVJcrmopgans\n"
    b"fICdkSTfb0dVqc13++bYn4i1b2R2os5YIkoGxdrM5aZB7KF9r1xwgrendTF4/BwP\n"
    b"gQq2khNtKebv9Yr0kOPynFIsgx5BHk99wrzfwidJUFuJJgQ9W0YOf7EGkbnZvPT+\n"
    b"hV0aeLmJAb5jjWhbDciqUjR3O23JQhzVj4U3vo2TeN7VYmNJsX+fA4sZzIbYSei9\n"
    b"ps7GZruiRcKgqgUj1l8HjIGMHqd9lccchk/BYyAGxAbgGisntvfJdPZO09wG8rHh\n"
    b"eS6FYkkXAKBO49WbhE9aVLJH0zgA6gTfyEvOOOS1\n"
    b"\n"
    b"------E0314CC5D732C92AE2D7A3BACDCDCFCE--\n"
)


class TestOpenSSL:
    def test_binding_loads(self):
        binding = Binding()
        assert binding
        assert binding.lib
        assert binding.ffi

    def test_ssl_ctx_options(self):
        # Test that we're properly handling 32-bit unsigned on all platforms.
        b = Binding()
        # SSL_OP_ALL is 0 on BoringSSL
        if not b.lib.CRYPTOGRAPHY_IS_BORINGSSL:
            assert b.lib.SSL_OP_ALL > 0
        ctx = b.lib.SSL_CTX_new(b.lib.TLS_method())
        assert ctx != b.ffi.NULL
        ctx = b.ffi.gc(ctx, b.lib.SSL_CTX_free)
        current_options = b.lib.SSL_CTX_get_options(ctx)
        resp = b.lib.SSL_CTX_set_options(ctx, b.lib.SSL_OP_ALL)
        expected_options = current_options | b.lib.SSL_OP_ALL
        assert resp == expected_options
        assert b.lib.SSL_CTX_get_options(ctx) == expected_options

    def test_ssl_options(self):
        # Test that we're properly handling 32-bit unsigned on all platforms.
        b = Binding()
        # SSL_OP_ALL is 0 on BoringSSL
        if not b.lib.CRYPTOGRAPHY_IS_BORINGSSL:
            assert b.lib.SSL_OP_ALL > 0
        ctx = b.lib.SSL_CTX_new(b.lib.TLS_method())
        assert ctx != b.ffi.NULL
        ctx = b.ffi.gc(ctx, b.lib.SSL_CTX_free)
        ssl = b.lib.SSL_new(ctx)
        ssl = b.ffi.gc(ssl, b.lib.SSL_free)
        current_options = b.lib.SSL_get_options(ssl)
        resp = b.lib.SSL_set_options(ssl, b.lib.SSL_OP_ALL)
        expected_options = current_options | b.lib.SSL_OP_ALL
        assert resp == expected_options
        assert b.lib.SSL_get_options(ssl) == expected_options

    def test_conditional_removal(self):
        b = Binding()

        if not b.lib.CRYPTOGRAPHY_IS_LIBRESSL:
            assert b.lib.TLS_ST_OK
        else:
            with pytest.raises(AttributeError):
                b.lib.TLS_ST_OK

    def test_openssl_assert_error_on_stack(self):
        b = Binding()
        b.lib.ERR_put_error(
            b.lib.ERR_LIB_EVP,
            b.lib.EVP_F_EVP_ENCRYPTFINAL_EX,
            b.lib.EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH,
            b"",
            -1,
        )
        with pytest.raises(InternalError) as exc_info:
            _openssl_assert(False)

        error = exc_info.value.err_code[0]
        assert error.lib == b.lib.ERR_LIB_EVP
        assert error.reason == b.lib.EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH
        if not b.lib.CRYPTOGRAPHY_IS_BORINGSSL:
            assert b"data not multiple of block length" in error.reason_text

    def test_pkcs7_verify_empty_digest_set_keeps_indata(self):
        # CVE-2026-45447: with an empty digestAlgorithms SET PKCS7_verify()
        # used to free the caller-owned indata BIO, so the caller's own
        # BIO_free() of the detached content became a use-after-free/double
        # free. Run it in a subprocess so the memory corruption surfaces as a
        # crash of that process instead of the test runner.
        b = Binding()
        if not b.lib.Cryptography_HAS_PKCS7_FUNCS:
            pytest.skip("Requires PKCS7_verify")

        code = textwrap.dedent(
            """
            import sys

            from cryptography.hazmat.bindings.openssl.binding import Binding

            PKCS7_NOVERIFY = 0x20

            b = Binding()
            lib, ffi = b.lib, b.ffi
            data = sys.stdin.buffer.read()
            bio = lib.BIO_new_mem_buf(data, len(data))
            assert bio != ffi.NULL
            bcont = ffi.new("BIO **")
            p7 = lib.SMIME_read_PKCS7(bio, bcont)
            assert p7 != ffi.NULL
            assert bcont[0] != ffi.NULL
            # Without digests nothing can be verified, so this must fail...
            res = lib.PKCS7_verify(
                p7, ffi.NULL, ffi.NULL, bcont[0], ffi.NULL, PKCS7_NOVERIFY
            )
            assert res == 0, res
            # ...and leave the detached content BIO owned by the caller.
            assert lib.BIO_free(bcont[0]) == 1
            lib.PKCS7_free(p7)
            assert lib.BIO_free(bio) == 1
            lib.ERR_clear_error()
            sys.stdout.write("OK")
            """
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join(sys.path)
        # pytest-cov instruments subprocesses; coverage is not needed here.
        env.pop("COV_CORE_CONFIG", None)
        env.pop("COV_CORE_DATAFILE", None)
        env.pop("COV_CORE_SOURCE", None)
        proc = subprocess.run(
            [sys.executable, "-c", code],
            input=_PKCS7_EMPTY_DIGEST_SET_SMIME,
            env=env,
            capture_output=True,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout == b"OK"

    def test_x509_check_host_skips_othername_san(self):
        # CVE-2024-6119: OpenSSL's hostname check took an otherName
        # subjectAltName as a dNSName candidate and read the OTHERNAME as an
        # ASN1_STRING (a type confusion that can crash the checker). Such a
        # SAN also counted as "SAN present", which turned off the subject CN
        # fallback. A fixed library skips otherName SANs for hostname checks,
        # so a certificate whose only SAN is an otherName still matches its
        # CN; the vulnerable one reports X509_V_ERR_HOSTNAME_MISMATCH.
        b = Binding()
        if b.lib.CRYPTOGRAPHY_IS_BORINGSSL:
            pytest.skip("Requires the OpenSSL subject CN fallback")
        lib, ffi = b.lib, b.ffi

        host = b"mx1.example.com"
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, host.decode("ascii"))]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        # Microsoft UPN otherName, UTF8String value.
                        x509.OtherName(
                            type_id=x509.ObjectIdentifier(
                                "1.3.6.1.4.1.311.20.2.3"
                            ),
                            value=b"\x0c\x0fjoe@example.com",
                        )
                    ]
                ),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        der = cert.public_bytes(serialization.Encoding.DER)
        der_buf = ffi.new("char[]", der)
        bio = lib.BIO_new_mem_buf(der_buf, len(der))
        assert bio != ffi.NULL
        bio = ffi.gc(bio, lib.BIO_free)
        x509_cert = lib.d2i_X509_bio(bio, ffi.NULL)
        assert x509_cert != ffi.NULL
        x509_cert = ffi.gc(x509_cert, lib.X509_free)

        store = lib.X509_STORE_new()
        assert store != ffi.NULL
        store = ffi.gc(store, lib.X509_STORE_free)
        assert lib.X509_STORE_add_cert(store, x509_cert) == 1
        param = lib.X509_VERIFY_PARAM_new()
        assert param != ffi.NULL
        param = ffi.gc(param, lib.X509_VERIFY_PARAM_free)
        assert lib.X509_VERIFY_PARAM_set1_host(param, host, len(host)) == 1
        assert lib.X509_STORE_set1_param(store, param) == 1

        store_ctx = lib.X509_STORE_CTX_new()
        assert store_ctx != ffi.NULL
        store_ctx = ffi.gc(store_ctx, lib.X509_STORE_CTX_free)
        assert (
            lib.X509_STORE_CTX_init(store_ctx, store, x509_cert, ffi.NULL)
            == 1
        )
        res = lib.X509_verify_cert(store_ctx)
        err = lib.X509_STORE_CTX_get_error(store_ctx)
        lib.ERR_clear_error()
        assert err != lib.X509_V_ERR_HOSTNAME_MISMATCH
        assert err == lib.X509_V_OK, err
        assert res == 1

    def test_version_mismatch(self):
        with pytest.raises(ImportError):
            _verify_package_version("nottherightversion")

    def test_rust_internal_error(self):
        with pytest.raises(InternalError) as exc_info:
            rust_openssl.raise_openssl_error()

        assert len(exc_info.value.err_code) == 0

        b = Binding()
        b.lib.ERR_put_error(
            b.lib.ERR_LIB_EVP,
            b.lib.EVP_F_EVP_ENCRYPTFINAL_EX,
            b.lib.EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH,
            b"",
            -1,
        )
        with pytest.raises(InternalError) as exc_info:
            rust_openssl.raise_openssl_error()

        error = exc_info.value.err_code[0]
        assert error.lib == b.lib.ERR_LIB_EVP
        assert error.reason == b.lib.EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH
        if not b.lib.CRYPTOGRAPHY_IS_BORINGSSL:
            assert b"data not multiple of block length" in error.reason_text
