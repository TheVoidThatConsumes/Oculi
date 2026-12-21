"""SAML 2.0 SP-initiated login with signed-assertion verification.

The optional ``signxml`` dependency performs XMLDSIG verification; secrets and
private keys are never accepted here.  The IdP signing certificate is pinned
in configuration, and audience/recipient/InResponseTo/time conditions are
checked after verification.
"""
from __future__ import annotations

import base64
import secrets
import time
import zlib
from datetime import datetime, timezone
from urllib.parse import urlparse
from urllib.parse import urlencode
from xml.sax.saxutils import escape

from .auth import ROLES

NS_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_DS = "http://www.w3.org/2000/09/xmldsig#"


class SAMLError(Exception):
    pass


class SAMLClient:
    def __init__(self, cfg: dict):
        self.cfg = dict(cfg or {})
        self.sp_entity_id = str(self.cfg.get("sp_entity_id", "")).strip()
        self.acs_url = str(self.cfg.get("acs_url", "")).strip()
        self.sso_url = str(self.cfg.get("sso_url", "")).strip()
        self.idp_entity_id = str(self.cfg.get("idp_entity_id", "")).strip()
        self.idp_cert = str(self.cfg.get("idp_cert", "")).strip()
        self.default_role = str(self.cfg.get("default_role", "viewer"))
        self.admin_emails = {
            str(x).lower() for x in (self.cfg.get("admin_emails") or [])
        }
        self.username_attribute = str(
            self.cfg.get("username_attribute", "email"))
        self.role_attribute = str(self.cfg.get("role_attribute", "role"))
        self.role_map = dict(self.cfg.get("role_map") or {})
        self.tenant_attribute = str(self.cfg.get("tenant_attribute", "tenant"))
        self.default_tenant = str(self.cfg.get("default_tenant", "default"))
        self.timeout = float(self.cfg.get("timeout", 10))
        self._pending: dict[str, dict] = {}
        self._lock = __import__("threading").Lock()
        if not all((self.sp_entity_id, self.acs_url, self.sso_url,
                    self.idp_entity_id, self.idp_cert)):
            raise SAMLError(
                "auth.saml requires sp_entity_id, acs_url, sso_url, "
                "idp_entity_id, and idp_cert")
        for label, url in (("acs_url", self.acs_url),
                           ("sso_url", self.sso_url)):
            parsed = urlparse(url)
            if parsed.scheme == "http" and parsed.hostname not in (
                    "localhost", "127.0.0.1", "::1"):
                raise SAMLError(
                    f"auth.saml {label} must use HTTPS outside loopback")
        try:
            from pathlib import Path
            if Path(self.idp_cert).exists():
                self.idp_cert = Path(self.idp_cert).read_text()
        except OSError:
            pass

    @property
    def name(self) -> str:
        return str(self.cfg.get("name", "SAML"))

    def public_config(self) -> dict:
        return {"enabled": True, "name": self.name}

    def start(self, next_path: str = "/") -> dict:
        request_id = "_" + secrets.token_hex(16)
        state = secrets.token_urlsafe(32)
        issued = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        xml = (
            f'<samlp:AuthnRequest xmlns:samlp="{NS_SAMLP}" '
            f'xmlns:saml="{NS_SAML}" ID="{request_id}" Version="2.0" '
            f'IssueInstant="{issued}" Destination="{escape(self.sso_url)}" '
            f'AssertionConsumerServiceURL="{escape(self.acs_url)}" '
            f'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
            f'<saml:Issuer>{escape(self.sp_entity_id)}</saml:Issuer>'
            '<samlp:NameIDPolicy AllowCreate="true" '
            'Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"/>'
            '</samlp:AuthnRequest>'
        ).encode()
        deflater = zlib.compressobj(wbits=-15)
        compressed = deflater.compress(xml) + deflater.flush()
        now = time.time()
        with self._lock:
            self._pending = {
                k: v for k, v in self._pending.items() if v["expires"] > now
            }
            self._pending[state] = {
                "request_id": request_id, "expires": now + 600,
                "next": next_path,
            }
        query = urlencode({
            "SAMLRequest": base64.b64encode(compressed).decode(),
            "RelayState": state,
        })
        sep = "&" if "?" in self.sso_url else "?"
        return {"state": state, "url": self.sso_url + sep + query}

    def consume(self, state: str) -> dict:
        with self._lock:
            pending = self._pending.pop(str(state or ""), None)
        if not pending or pending["expires"] < time.time():
            raise SAMLError("SAML RelayState is missing or expired")
        return pending

    def metadata(self) -> str:
        return (
            f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            f'entityID="{escape(self.sp_entity_id)}">'
            '<md:SPSSODescriptor '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified'
            '</md:NameIDFormat>'
            f'<md:AssertionConsumerService '
            'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
            f'Location="{escape(self.acs_url)}" index="0"/>'
            '</md:SPSSODescriptor></md:EntityDescriptor>'
        )

    def verify_response(self, xml_bytes: bytes, request_id: str) -> dict:
        try:
            from lxml import etree
            from signxml import XMLVerifier
        except ImportError as exc:
            raise SAMLError(
                "SAML requires the optional signxml package "
                "(pip install 'oculi[saml]')") from exc
        parser = etree.XMLParser(resolve_entities=False, no_network=True,
                                 load_dtd=False)
        try:
            root = etree.fromstring(xml_bytes, parser=parser)
        except Exception as exc:
            raise SAMLError("invalid SAML XML") from exc
        try:
            verified = XMLVerifier().verify(
                root, x509_cert=self.idp_cert, expect_references=1)
        except Exception as exc:
            raise SAMLError("SAML signature verification failed") from exc
        if isinstance(verified, list):
            verified = verified[0] if verified else None
        signed = getattr(verified, "signed_xml", None)
        if signed is None:
            raise SAMLError("SAML response was not signed")
        if signed.tag == f"{{{NS_SAML}}}Assertion":
            # Only the assertion is signed: the surrounding Response is
            # attacker-controlled and must carry no authority.
            assertion = signed
            response = None
        else:
            response = signed
            assertion = response.find(f".//{{{NS_SAML}}}Assertion")
        if assertion is None:
            raise SAMLError("SAML response has no assertion")

        def text(node, path):
            found = node.find(path)
            return found.text.strip() if found is not None and found.text else ""

        if response is not None:
            status = response.find(f".//{{{NS_SAMLP}}}StatusCode")
            if status is None or not str(status.get("Value", "")).endswith(
                    ":Success"):
                raise SAMLError("SAML authentication was not successful")
            if text(response, f"{{{NS_SAML}}}Issuer") != self.idp_entity_id:
                raise SAMLError("SAML issuer mismatch")
        if text(assertion, f"{{{NS_SAML}}}Issuer") != self.idp_entity_id:
            raise SAMLError("SAML assertion issuer mismatch")
        response_in_response_to = (response.get("InResponseTo")
                                   if response is not None else None)
        if (response_in_response_to is not None
                and response_in_response_to != request_id):
            raise SAMLError("SAML InResponseTo mismatch")
        response_destination = (response.get("Destination")
                                if response is not None else None)
        if (response_destination is not None
                and response_destination != self.acs_url):
            raise SAMLError("SAML destination mismatch")
        conditions = assertion.find(f"{{{NS_SAML}}}Conditions")
        if conditions is None:
            raise SAMLError("SAML assertion has no conditions")
        not_after = conditions.get("NotOnOrAfter")
        not_before = conditions.get("NotBefore")
        try:
            if not_after and datetime.fromisoformat(
                    not_after.replace("Z", "+00:00")).timestamp() + 60 < time.time():
                raise SAMLError("SAML assertion has expired")
            if not_before and datetime.fromisoformat(
                    not_before.replace("Z", "+00:00")).timestamp() - 60 > time.time():
                raise SAMLError("SAML assertion is not yet valid")
        except ValueError as exc:
            raise SAMLError("SAML condition time is invalid") from exc
        audience = conditions.find(
            f"{{{NS_SAML}}}AudienceRestriction/{{{NS_SAML}}}Audience")
        if audience is None or (audience.text or "").strip() != self.sp_entity_id:
            raise SAMLError("SAML audience mismatch")
        confirmation = assertion.find(
            f"{{{NS_SAML}}}Subject/{{{NS_SAML}}}SubjectConfirmation/"
            f"{{{NS_SAML}}}SubjectConfirmationData")
        if confirmation is None:
            raise SAMLError("SAML subject confirmation is missing")
        confirmation_recipient = confirmation.get("Recipient")
        if (confirmation_recipient is not None
                and confirmation_recipient != self.acs_url):
            raise SAMLError("SAML recipient mismatch")
        confirmation_in_response_to = confirmation.get("InResponseTo")
        if (confirmation_in_response_to is not None
                and confirmation_in_response_to != request_id):
            raise SAMLError("SAML subject InResponseTo mismatch")
        # Binding checks must be satisfied by *signed* data: an unsigned
        # Response cannot supply them.
        if (response_in_response_to is None
                and confirmation_in_response_to is None):
            raise SAMLError("SAML response has no InResponseTo")
        if confirmation_recipient is None and response_destination is None:
            raise SAMLError("SAML response has no destination")
        not_after = confirmation.get("NotOnOrAfter")
        if not_after:
            try:
                if datetime.fromisoformat(
                        not_after.replace("Z", "+00:00")).timestamp() + 60 < time.time():
                    raise SAMLError("SAML subject confirmation has expired")
            except ValueError as exc:
                raise SAMLError("SAML subject time is invalid") from exc
        if (conditions.get("NotOnOrAfter") is None
                and confirmation.get("NotOnOrAfter") is None):
            raise SAMLError("SAML assertion has no expiry")

        attributes: dict[str, str] = {}
        for attr in assertion.findall(f".//{{{NS_SAML}}}Attribute"):
            name = attr.get("Name")
            values = [
                (v.text or "").strip()
                for v in attr.findall(f"{{{NS_SAML}}}AttributeValue")
                if (v.text or "").strip()
            ]
            if name and values:
                attributes[name] = values[0]
        name_id = text(assertion, f"{{{NS_SAML}}}Subject/{{{NS_SAML}}}NameID")
        return {"name_id": name_id, "attributes": attributes}

    def identity(self, claims: dict) -> dict:
        attrs = claims.get("attributes") or {}
        email = str(attrs.get("email") or attrs.get("mail") or "").strip()
        username = str(attrs.get(self.username_attribute) or email
                       or claims.get("name_id") or "").strip()
        if not username:
            raise SAMLError("SAML identity has no usable username")
        raw_role = attrs.get(self.role_attribute)
        role = self.role_map.get(str(raw_role), self.default_role)
        verified = str(attrs.get("email_verified", "")).lower()
        if (email.lower() in self.admin_emails
                and verified in ("true", "1", "yes")):
            role = "admin"
        if role not in ROLES:
            role = "viewer"
        tenant = str(attrs.get(self.tenant_attribute) or self.default_tenant)
        tenant = "".join(c for c in tenant[:64]
                         if c.isalnum() or c in "_.:-") or self.default_tenant
        return {"username": username[:200], "role": role, "tenant": tenant,
                "email": email,
                "subject": str(claims.get("name_id") or "")[:200]}
