"""SAML signature/condition tests using a locally generated IdP key."""
from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

pytest.importorskip("signxml")
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, methods

from oculi.auth import Auth
from oculi.correlate import Correlator
from oculi.saml import SAMLClient, SAMLError
from oculi.server import _build_handler
from oculi.storage import Storage


def _cert() -> tuple[object, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-idp")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(datetime(2030, 1, 1))
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return key, pem


def _response(key, pem: str, *, audience: str = "urn:oculi:sp",
              not_after: str = "2030-01-01T00:00:00Z",
              request_id: str = "_req") -> bytes:
    assertion = etree.fromstring(f"""
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
      ID="_assertion" Version="2.0" IssueInstant="2026-12-03T00:00:00Z">
      <saml:Issuer>https://idp.example</saml:Issuer>
      <saml:Subject>
        <saml:NameID>alice</saml:NameID>
        <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
          <saml:SubjectConfirmationData Recipient="https://oculi.example/auth/saml/acs"
            InResponseTo="{request_id}" NotOnOrAfter="{not_after}"/>
        </saml:SubjectConfirmation>
      </saml:Subject>
      <saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="{not_after}">
        <saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>
      </saml:Conditions>
      <saml:AttributeStatement>
        <saml:Attribute Name="uid"><saml:AttributeValue>alice</saml:AttributeValue></saml:Attribute>
        <saml:Attribute Name="email"><saml:AttributeValue>admin@example.com</saml:AttributeValue></saml:Attribute>
        <saml:Attribute Name="email_verified"><saml:AttributeValue>true</saml:AttributeValue></saml:Attribute>
        <saml:Attribute Name="role"><saml:AttributeValue>analyst</saml:AttributeValue></saml:Attribute>
        <saml:Attribute Name="tenant"><saml:AttributeValue>tenant-a</saml:AttributeValue></saml:Attribute>
      </saml:AttributeStatement>
    </saml:Assertion>
    """.encode())
    response = etree.fromstring(f"""
    <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
      xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
      ID="_response" Version="2.0" IssueInstant="2026-12-03T00:00:00Z"
      Destination="https://oculi.example/auth/saml/acs" InResponseTo="{request_id}">
      <saml:Issuer>https://idp.example</saml:Issuer>
      <samlp:Status><samlp:StatusCode
        Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
    </samlp:Response>
    """.encode())
    response.append(assertion)
    signed = XMLSigner(
        method=methods.enveloped, signature_algorithm="rsa-sha256",
        digest_algorithm="sha256",
    ).sign(response, key=key, cert=pem)
    return etree.tostring(signed)


def _client(pem: str) -> SAMLClient:
    return SAMLClient({
        "sp_entity_id": "urn:oculi:sp",
        "acs_url": "https://oculi.example/auth/saml/acs",
        "sso_url": "https://idp.example/sso",
        "idp_entity_id": "https://idp.example",
        "idp_cert": pem,
        "default_role": "viewer",
        "username_attribute": "uid",
        "admin_emails": ["admin@example.com"],
        "role_map": {"SecOps": "analyst"},
    })


def test_saml_start_metadata_and_signed_assertion():
    key, pem = _cert()
    client = _client(pem)
    flow = client.start("/cases")
    assert "SAMLRequest=" in flow["url"] and "RelayState=" in flow["url"]
    pending = client.consume(flow["state"])
    assert pending["next"] == "/cases"
    with pytest.raises(SAMLError):
        client.consume(flow["state"])

    claims = client.verify_response(
        _response(key, pem, request_id=pending["request_id"]),
        pending["request_id"])
    identity = client.identity(claims)
    assert identity == {"username": "alice", "role": "admin",
                        "tenant": "tenant-a", "email": "admin@example.com",
                        "subject": "alice"}
    metadata = client.metadata()
    assert "urn:oculi:sp" in metadata
    assert "AssertionConsumerService" in metadata


def test_http_saml_metadata_start_and_acs(tmp_path: Path):
    import base64
    import threading
    import urllib.error
    import urllib.parse
    import urllib.request
    from http.server import ThreadingHTTPServer

    key, pem = _cert()
    client = _client(pem)
    auth = Auth(tmp_path / "users.json", require_auth=True,
                allow_external=True)
    storage = Storage(tmp_path / "events.db")
    handler = _build_handler(storage, auth, Correlator(), None, [], {},
                             tmp_path, [], saml=client)
    handler.tls = False
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(NoRedirect)

    def get(path, cookie=None):
        req = urllib.request.Request(base + path)
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with opener.open(req, timeout=5) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    try:
        status, headers, body = get("/auth/saml/metadata")
        assert status == 200 and b"AssertionConsumerService" in body
        status, headers, _ = get("/auth/saml/start")
        assert status == 302
        location = headers["Location"]
        state = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["RelayState"][0]
        pending = client._pending[state]
        response = _response(key, pem, request_id=pending["request_id"])
        data = urllib.parse.urlencode({
            "RelayState": state,
            "SAMLResponse": base64.b64encode(response).decode(),
        }).encode()
        req = urllib.request.Request(base + "/auth/saml/acs", data=data,
                                     headers={
                                         "Content-Type":
                                         "application/x-www-form-urlencoded",
                                         "Cookie": f"oculi_saml={state}",
                                         "Origin": "https://idp.example",
                                     })
        try:
            with opener.open(req, timeout=5) as resp:
                assert resp.status == 302
                cookie = dict(resp.headers).get("Set-Cookie", "")
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
            cookie = dict(exc.headers).get("Set-Cookie", "")
        assert "oculi_session=" in cookie
        token = cookie.split("oculi_session=", 1)[1].split(";", 1)[0]
        assert auth.session(token)["username"] == "alice"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        storage.close()


def test_saml_rejects_wrong_audience_and_expired_assertion():
    key, pem = _cert()
    client = _client(pem)
    request_id = "_req"
    with pytest.raises(SAMLError):
        client.verify_response(
            _response(key, pem, audience="urn:other:sp",
                      request_id=request_id), request_id)
    with pytest.raises(SAMLError):
        client.verify_response(
            _response(key, pem, not_after="2020-01-01T00:00:00Z",
                      request_id=request_id), request_id)



def test_unsigned_response_cannot_supply_binding_fields():
    """A captured signed assertion must not be replayed in a forged Response.

    The assertion is signed on its own (exclusive c14n, as an IdP that signs
    only the assertion would), then wrapped in an unsigned Response that claims
    the InResponseTo the assertion itself does not carry.
    """
    key, pem = _cert()
    client = _client(pem)
    assertion = etree.fromstring(b"""
    <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
      ID="_assertion" Version="2.0" IssueInstant="2026-12-03T00:00:00Z">
      <saml:Issuer>https://idp.example</saml:Issuer>
      <saml:Subject>
        <saml:NameID>alice</saml:NameID>
        <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
          <saml:SubjectConfirmationData Recipient="https://oculi.example/auth/saml/acs"
            NotOnOrAfter="2030-01-01T00:00:00Z"/>
        </saml:SubjectConfirmation>
      </saml:Subject>
      <saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2030-01-01T00:00:00Z">
        <saml:AudienceRestriction><saml:Audience>urn:oculi:sp</saml:Audience></saml:AudienceRestriction>
      </saml:Conditions>
    </saml:Assertion>
    """)
    signed = XMLSigner(
        method=methods.enveloped,
        c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
        signature_algorithm="rsa-sha256", digest_algorithm="sha256",
    ).sign(assertion, key=key, cert=pem)
    forged = etree.fromstring(b"""
    <samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
      xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
      ID="_forged" Version="2.0" IssueInstant="2026-12-03T00:00:00Z"
      Destination="https://oculi.example/auth/saml/acs" InResponseTo="_req">
      <saml:Issuer>https://idp.example</saml:Issuer>
      <samlp:Status><samlp:StatusCode
        Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
    </samlp:Response>
    """)
    forged.append(signed)
    with pytest.raises(SAMLError, match="InResponseTo"):
        client.verify_response(etree.tostring(forged), "_req")
