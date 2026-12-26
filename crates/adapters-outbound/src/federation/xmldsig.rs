//! Pure-Rust SAML 2.0 XML-DSig verifier, safe XML DOM parser, W3C C14N (Exclusive & Inclusive),
//! and bounded assertion-ID replay cache.
//!
//! Security properties:
//! - Strict XML 1.0 + Namespaces 1.0 parser rejecting DTD/`<!DOCTYPE`/`<!ENTITY` (XXE/Billion Laughs),
//!   unknown named entities, duplicate attributes, unbound prefixes, malformed nesting, and duplicate
//!   `ID`/`Id`/`id`/`xml:id` attributes across the entire document.
//! - Exact W3C Exclusive C14N 1.0 (`#` / `#WithComments`, honoring `InclusiveNamespaces/@PrefixList`)
//!   and Inclusive C14N 1.0 (`REC-xml-c14n-20010315` / `#WithComments`).
//! - XML Signature Wrapping (XSW) resistance: requires unique IDs, single `<ds:Reference URI="#...">`
//!   matching the exact signed element's `ID`, mandatory `enveloped-signature` transform, structural
//!   placement checks, and returns the exact verified DOM element subtree for claim extraction.
//! - Fail-closed X.509 verification using configured IdP certificate(s) only (never trusting an
//!   embedded `<ds:X509Certificate>`, and rejecting mismatched embedded certificates).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::traits::PublicKeyParts as _;
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use x509_parser::prelude::FromDer as _;

/// XML-DSig core namespace.
pub const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// Exclusive XML Canonicalization namespace.
pub const EC_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// SAML 2.0 protocol namespace.
pub const SAMLP_NS: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 assertion namespace.
pub const SAML_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// Built-in XML namespace.
pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
/// Built-in XMLNS namespace.
pub const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";

/// Transform URI for enveloped XML-DSig signatures.
pub const TRANSFORM_ENVELOPED_SIGNATURE: &str =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

/// Exclusive C14N without comments.
pub const C14N_EXC_OMIT_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// Exclusive C14N with comments.
pub const C14N_EXC_WITH_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
/// Inclusive C14N 1.0 without comments.
pub const C14N_INC_OMIT_COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
/// Inclusive C14N 1.0 with comments.
pub const C14N_INC_WITH_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";

/// Digest algorithm URIs.
pub const DIGEST_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
pub const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
pub const DIGEST_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
pub const DIGEST_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

/// Signature algorithm URIs.
pub const SIG_RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
pub const SIG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
pub const SIG_RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
pub const SIG_RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
pub const SIG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

const MAX_XML_BYTES: usize = 2 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;
const MAX_XML_NODES: usize = 50_000;
const MAX_XML_ATTRS: usize = 256;
const MIN_RSA_BITS: usize = 2048;
const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 16_384;
const MAX_REPLAY_CACHE_TTL_HOURS: i64 = 24;

/// Error returned by XML parsing, canonicalization, XML-DSig verification, or replay checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlDsigError {
    /// XML syntax, DTD/XXE, nesting, or limit violation.
    MalformedXml(String),
    /// Duplicate `ID` attribute value detected (XSW defense).
    DuplicateId(String),
    /// Configured IdP certificate is empty.
    MissingCertificate,
    /// Certificate PEM/DER could not be parsed or contains an unsupported key.
    InvalidCertificate(String),
    /// Expected `<ds:Signature>` element is missing.
    MissingSignature(String),
    /// Embedded `<ds:X509Certificate>` does not match configured trusted certificate.
    CertificateMismatch,
    /// Structural or XSW violation (e.g., multiple assertions, bad reference URI, bad transforms).
    InvalidStructure(String),
    /// Unsupported canonicalization, transform, digest, or signature algorithm.
    UnsupportedAlgorithm(String),
    /// `<ds:DigestValue>` does not match canonicalized referenced element.
    DigestMismatch,
    /// Cryptographic verification of `<ds:SignatureValue>` failed.
    SignatureInvalid(String),
    /// Assertion ID has already been consumed within its validity window.
    ReplayedAssertionId(String),
}

impl XmlDsigError {
    /// Machine-readable diagnostic error code for dry-run inspection reports.
    #[must_use]
    pub fn diagnostic_code(&self) -> &'static str {
        match self {
            Self::MalformedXml(_) => "invalid_xml",
            Self::DuplicateId(_) => "duplicate_id",
            Self::MissingCertificate => "missing_certificate",
            Self::InvalidCertificate(_) => "invalid_certificate",
            Self::MissingSignature(_) => "missing_signature",
            Self::CertificateMismatch => "certificate_mismatch",
            Self::InvalidStructure(_) => "invalid_signature_structure",
            Self::UnsupportedAlgorithm(_) => "unsupported_algorithm",
            Self::DigestMismatch => "digest_mismatch",
            Self::SignatureInvalid(_) => "signature_invalid",
            Self::ReplayedAssertionId(_) => "replayed_assertion",
        }
    }
}

impl fmt::Display for XmlDsigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedXml(m) => write!(f, "malformed XML: {m}"),
            Self::DuplicateId(id) => write!(f, "duplicate XML ID attribute '{id}'"),
            Self::MissingCertificate => {
                write!(f, "no trusted IdP X.509 certificate is configured")
            }
            Self::InvalidCertificate(m) => write!(f, "invalid X.509 certificate: {m}"),
            Self::MissingSignature(m) => write!(f, "missing XML-DSig signature: {m}"),
            Self::CertificateMismatch => write!(
                f,
                "embedded <ds:X509Certificate> does not match configured trusted certificate"
            ),
            Self::InvalidStructure(m) => write!(f, "invalid XML-DSig structure: {m}"),
            Self::UnsupportedAlgorithm(m) => write!(f, "unsupported XML-DSig algorithm: {m}"),
            Self::DigestMismatch => write!(f, "XML-DSig reference digest mismatch"),
            Self::SignatureInvalid(m) => write!(f, "XML-DSig signature verification failed: {m}"),
            Self::ReplayedAssertionId(id) => {
                write!(f, "SAML assertion ID '{id}' has already been used")
            }
        }
    }
}

impl std::error::Error for XmlDsigError {}

/// Supported XML Canonicalization algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum C14nAlgorithm {
    ExclusiveOmitComments,
    ExclusiveWithComments,
    InclusiveOmitComments,
    InclusiveWithComments,
}

impl C14nAlgorithm {
    pub fn from_uri(uri: &str) -> Result<Self, XmlDsigError> {
        match uri {
            C14N_EXC_OMIT_COMMENTS => Ok(Self::ExclusiveOmitComments),
            C14N_EXC_WITH_COMMENTS => Ok(Self::ExclusiveWithComments),
            C14N_INC_OMIT_COMMENTS => Ok(Self::InclusiveOmitComments),
            C14N_INC_WITH_COMMENTS => Ok(Self::InclusiveWithComments),
            other => Err(XmlDsigError::UnsupportedAlgorithm(format!(
                "unsupported canonicalization algorithm '{other}'"
            ))),
        }
    }

    #[must_use]
    pub fn uri(self) -> &'static str {
        match self {
            Self::ExclusiveOmitComments => C14N_EXC_OMIT_COMMENTS,
            Self::ExclusiveWithComments => C14N_EXC_WITH_COMMENTS,
            Self::InclusiveOmitComments => C14N_INC_OMIT_COMMENTS,
            Self::InclusiveWithComments => C14N_INC_WITH_COMMENTS,
        }
    }

    #[must_use]
    fn is_exclusive(self) -> bool {
        matches!(
            self,
            Self::ExclusiveOmitComments | Self::ExclusiveWithComments
        )
    }

    #[must_use]
    fn with_comments(self) -> bool {
        matches!(
            self,
            Self::ExclusiveWithComments | Self::InclusiveWithComments
        )
    }
}

/// Supported XML-DSig digest algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    pub fn from_uri(uri: &str) -> Result<Self, XmlDsigError> {
        match uri {
            DIGEST_SHA1 => Ok(Self::Sha1),
            DIGEST_SHA256 => Ok(Self::Sha256),
            DIGEST_SHA384 => Ok(Self::Sha384),
            DIGEST_SHA512 => Ok(Self::Sha512),
            other => Err(XmlDsigError::UnsupportedAlgorithm(format!(
                "unsupported digest algorithm '{other}'"
            ))),
        }
    }

    #[must_use]
    pub fn uri(self) -> &'static str {
        match self {
            Self::Sha1 => DIGEST_SHA1,
            Self::Sha256 => DIGEST_SHA256,
            Self::Sha384 => DIGEST_SHA384,
            Self::Sha512 => DIGEST_SHA512,
        }
    }

    #[must_use]
    pub fn compute(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// Supported XML-DSig signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    RsaSha1,
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaSha256,
}

impl SignatureAlgorithm {
    pub fn from_uri(uri: &str) -> Result<Self, XmlDsigError> {
        match uri {
            SIG_RSA_SHA1 => Ok(Self::RsaSha1),
            SIG_RSA_SHA256 => Ok(Self::RsaSha256),
            SIG_RSA_SHA384 => Ok(Self::RsaSha384),
            SIG_RSA_SHA512 => Ok(Self::RsaSha512),
            SIG_ECDSA_SHA256 => Ok(Self::EcdsaSha256),
            other => Err(XmlDsigError::UnsupportedAlgorithm(format!(
                "unsupported signature algorithm '{other}'"
            ))),
        }
    }

    #[must_use]
    pub fn uri(self) -> &'static str {
        match self {
            Self::RsaSha1 => SIG_RSA_SHA1,
            Self::RsaSha256 => SIG_RSA_SHA256,
            Self::RsaSha384 => SIG_RSA_SHA384,
            Self::RsaSha512 => SIG_RSA_SHA512,
            Self::EcdsaSha256 => SIG_ECDSA_SHA256,
        }
    }
}

/// Parsed XML document rooted at a single well-formed element.
#[derive(Debug, Clone)]
pub struct XmlDocument {
    pub root: XmlElement,
}

/// A parsed XML element node with explicit namespace declarations and resolved namespaces.
#[derive(Debug, Clone)]
pub struct XmlElement {
    pub prefix: Option<String>,
    pub local_name: String,
    pub namespace_uri: Option<String>,
    /// Namespace declarations explicitly written on this element:
    /// `None` => `xmlns="..."`, `Some(p)` => `xmlns:p="..."`.
    pub ns_decls: BTreeMap<Option<String>, String>,
    /// Non-xmlns attributes explicitly written on this element.
    pub attributes: Vec<XmlAttribute>,
    /// Child nodes in document order.
    pub children: Vec<XmlNode>,
}

/// A parsed XML attribute (excluding `xmlns` declarations).
#[derive(Debug, Clone)]
pub struct XmlAttribute {
    pub prefix: Option<String>,
    pub local_name: String,
    pub namespace_uri: Option<String>,
    pub value: String,
}

/// Child node within an `XmlElement`.
#[derive(Debug, Clone)]
pub enum XmlNode {
    Element(XmlElement),
    Text(String),
    Comment(String),
    ProcessingInstruction { target: String, data: String },
}

impl XmlElement {
    /// Returns the qualified tag name (`prefix:local` or `local`).
    #[must_use]
    pub fn qname(&self) -> String {
        match &self.prefix {
            Some(p) => format!("{p}:{}", self.local_name),
            None => self.local_name.clone(),
        }
    }

    /// Returns `true` if this element has the exact namespace URI and local name.
    #[must_use]
    pub fn is_named(&self, ns: &str, local: &str) -> bool {
        self.namespace_uri.as_deref() == Some(ns) && self.local_name == local
    }

    /// Looks up an unprefixed attribute value by local name.
    #[must_use]
    pub fn attr(&self, local_name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.namespace_uri.is_none() && a.local_name == local_name)
            .map(|a| a.value.as_str())
    }

    /// Iterates over direct child elements.
    pub fn child_elements(&self) -> impl Iterator<Item = &XmlElement> {
        self.children.iter().filter_map(|n| match n {
            XmlNode::Element(el) => Some(el),
            _ => None,
        })
    }

    /// Iterates over direct child elements matching `(ns, local_name)`.
    pub fn child_elements_named<'a>(
        &'a self,
        ns: &'a str,
        local: &'a str,
    ) -> impl Iterator<Item = &'a XmlElement> {
        self.child_elements()
            .filter(move |el| el.is_named(ns, local))
    }

    /// Returns the first direct child element matching `(ns, local_name)`.
    #[must_use]
    pub fn first_child_named(&self, ns: &str, local: &str) -> Option<&XmlElement> {
        self.child_elements().find(|el| el.is_named(ns, local))
    }

    /// Concatenates all text nodes inside this element (recursively in document order).
    #[must_use]
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        self.collect_text(&mut out);
        out
    }

    fn collect_text(&self, out: &mut String) {
        for node in &self.children {
            match node {
                XmlNode::Text(t) => out.push_str(t),
                XmlNode::Element(el) => el.collect_text(out),
                XmlNode::Comment(_) | XmlNode::ProcessingInstruction { .. } => {}
            }
        }
    }

    /// Returns trimmed text content if non-empty.
    #[must_use]
    pub fn trimmed_text(&self) -> Option<String> {
        let text = self.text_content();
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }
}

/// Parses an XML string strictly into an `XmlDocument`, rejecting DTD/XXE, unknown entities,
/// duplicate attributes, unbound prefixes, malformed nesting, and duplicate `ID` values.
pub fn parse_xml(input: &str) -> Result<XmlDocument, XmlDsigError> {
    if input.len() > MAX_XML_BYTES {
        return Err(XmlDsigError::MalformedXml(format!(
            "XML document exceeds maximum size of {MAX_XML_BYTES} bytes"
        )));
    }
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    // XML 1.0 Section 2.11: normalize CRLF and standalone CR to LF before parsing.
    let normalized = normalize_line_endings(stripped);
    let mut parser = XmlParser::new(&normalized);
    let root = parser.parse_document()?;
    let mut seen_ids = HashSet::new();
    validate_unique_ids(&root, &mut seen_ids)?;
    Ok(XmlDocument { root })
}

fn normalize_line_endings(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(c);
        }
    }
    out
}

fn validate_unique_ids(el: &XmlElement, seen: &mut HashSet<String>) -> Result<(), XmlDsigError> {
    for attr in &el.attributes {
        let is_id_attr = (attr.namespace_uri.is_none()
            && matches!(attr.local_name.as_str(), "ID" | "Id" | "id"))
            || (attr.namespace_uri.as_deref() == Some(XML_NS) && attr.local_name == "id");
        if is_id_attr {
            if attr.value.trim().is_empty() {
                return Err(XmlDsigError::MalformedXml(format!(
                    "empty {} attribute on <{}>",
                    attr.local_name,
                    el.qname()
                )));
            }
            if !seen.insert(attr.value.clone()) {
                return Err(XmlDsigError::DuplicateId(attr.value.clone()));
            }
        }
    }
    for child in el.child_elements() {
        validate_unique_ids(child, seen)?;
    }
    Ok(())
}

struct XmlParser<'a> {
    src: &'a str,
    pos: usize,
    node_count: usize,
}

impl<'a> XmlParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            node_count: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn bump_node(&mut self) -> Result<(), XmlDsigError> {
        self.node_count += 1;
        if self.node_count > MAX_XML_NODES {
            return Err(XmlDsigError::MalformedXml(format!(
                "XML document exceeds maximum node limit ({MAX_XML_NODES})"
            )));
        }
        Ok(())
    }

    fn skip_whitespace(&mut self) {
        while let Some(b) = self.rest().as_bytes().first().copied() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_document(&mut self) -> Result<XmlElement, XmlDsigError> {
        // Optional XML declaration strictly at byte 0.
        if self.rest().starts_with("<?xml")
            && self
                .rest()
                .as_bytes()
                .get(5)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'?'))
        {
            self.parse_xml_declaration()?;
        }

        // Prolog: whitespace, comments, PIs only (reject DTD/DOCTYPE).
        self.skip_misc()?;

        if self.is_eof() {
            return Err(XmlDsigError::MalformedXml("empty XML document".into()));
        }
        if !self.rest().starts_with('<')
            || self.rest().starts_with("</")
            || self.rest().starts_with("<!")
            || self.rest().starts_with("<?")
        {
            return Err(XmlDsigError::MalformedXml(
                "expected root XML element".into(),
            ));
        }

        let ns_scope = BTreeMap::new();
        let root = self.parse_element(&ns_scope, 0)?;

        // Epilog: whitespace, comments, PIs only.
        self.skip_misc()?;
        if !self.is_eof() {
            return Err(XmlDsigError::MalformedXml(
                "unexpected trailing content after root element".into(),
            ));
        }

        Ok(root)
    }

    fn parse_xml_declaration(&mut self) -> Result<(), XmlDsigError> {
        let Some(end) = self.rest().find("?>") else {
            return Err(XmlDsigError::MalformedXml(
                "unterminated XML declaration".into(),
            ));
        };
        let decl_body = &self.rest()[5..end];
        if decl_body.contains('<') {
            return Err(XmlDsigError::MalformedXml(
                "invalid '<' in XML declaration".into(),
            ));
        }
        self.pos += end + 2;
        Ok(())
    }

    fn skip_misc(&mut self) -> Result<(), XmlDsigError> {
        loop {
            self.skip_whitespace();
            if self.rest().starts_with("<!--") {
                let _ = self.parse_comment()?;
            } else if self.rest().starts_with("<?") {
                let _ = self.parse_pi()?;
            } else if self.rest().starts_with("<!") {
                return Err(XmlDsigError::MalformedXml(
                    "DTD/DOCTYPE/ENTITY declarations are forbidden".into(),
                ));
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_comment(&mut self) -> Result<String, XmlDsigError> {
        self.bump_node()?;
        if !self.rest().starts_with("<!--") {
            return Err(XmlDsigError::MalformedXml("expected XML comment".into()));
        }
        self.pos += 4;
        let Some(end) = self.rest().find("-->") else {
            return Err(XmlDsigError::MalformedXml(
                "unterminated XML comment".into(),
            ));
        };
        let body = &self.rest()[..end];
        if body.contains("--") || body.ends_with('-') {
            return Err(XmlDsigError::MalformedXml(
                "XML comment must not contain '--' or end with '-'".into(),
            ));
        }
        self.pos += end + 3;
        Ok(body.to_owned())
    }

    fn parse_pi(&mut self) -> Result<(String, String), XmlDsigError> {
        self.bump_node()?;
        if !self.rest().starts_with("<?") {
            return Err(XmlDsigError::MalformedXml(
                "expected processing instruction".into(),
            ));
        }
        self.pos += 2;
        let target = self.parse_name()?;
        if target.eq_ignore_ascii_case("xml") {
            return Err(XmlDsigError::MalformedXml(
                "processing instruction target 'xml' is reserved".into(),
            ));
        }
        let has_ws = self
            .rest()
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'));
        let Some(end) = self.rest().find("?>") else {
            return Err(XmlDsigError::MalformedXml(
                "unterminated processing instruction".into(),
            ));
        };
        let raw_data = &self.rest()[..end];
        if !raw_data.is_empty() && !has_ws {
            return Err(XmlDsigError::MalformedXml(
                "processing instruction requires whitespace after target".into(),
            ));
        }
        let data = raw_data
            .trim_start_matches([' ', '\t', '\n', '\r'])
            .to_owned();
        self.pos += end + 2;
        Ok((target, data))
    }

    fn parse_cdata(&mut self) -> Result<String, XmlDsigError> {
        if !self.rest().starts_with("<![CDATA[") {
            return Err(XmlDsigError::MalformedXml("expected CDATA section".into()));
        }
        self.pos += 9;
        let Some(end) = self.rest().find("]]>") else {
            return Err(XmlDsigError::MalformedXml(
                "unterminated CDATA section".into(),
            ));
        };
        let text = self.rest()[..end].to_owned();
        self.pos += end + 3;
        Ok(text)
    }

    fn parse_element(
        &mut self,
        parent_ns: &BTreeMap<Option<String>, String>,
        depth: usize,
    ) -> Result<XmlElement, XmlDsigError> {
        if depth >= MAX_XML_DEPTH {
            return Err(XmlDsigError::MalformedXml(format!(
                "XML nesting exceeds maximum depth ({MAX_XML_DEPTH})"
            )));
        }
        self.bump_node()?;
        if !self.rest().starts_with('<') {
            return Err(XmlDsigError::MalformedXml("expected '<'".into()));
        }
        self.pos += 1;

        let raw_tag = self.parse_name()?;
        let (tag_prefix, tag_local) = split_qname(&raw_tag)?;

        let mut seen_raw_attrs = HashSet::new();
        let mut ns_decls: BTreeMap<Option<String>, String> = BTreeMap::new();
        let mut raw_attrs: Vec<(String, String)> = Vec::new();

        let self_closing = loop {
            let before_ws = self.pos;
            self.skip_whitespace();
            let saw_ws = self.pos > before_ws;

            if self.rest().starts_with("/>") {
                self.pos += 2;
                break true;
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break false;
            }
            if !saw_ws {
                return Err(XmlDsigError::MalformedXml(format!(
                    "expected whitespace before attribute in <{raw_tag}>"
                )));
            }
            if raw_attrs.len() + ns_decls.len() >= MAX_XML_ATTRS {
                return Err(XmlDsigError::MalformedXml(format!(
                    "element <{raw_tag}> exceeds maximum attribute count ({MAX_XML_ATTRS})"
                )));
            }

            let attr_name = self.parse_name()?;
            if !seen_raw_attrs.insert(attr_name.clone()) {
                return Err(XmlDsigError::MalformedXml(format!(
                    "duplicate attribute '{attr_name}' on <{raw_tag}>"
                )));
            }
            self.skip_whitespace();
            if !self.rest().starts_with('=') {
                return Err(XmlDsigError::MalformedXml(format!(
                    "expected '=' after attribute '{attr_name}'"
                )));
            }
            self.pos += 1;
            self.skip_whitespace();
            let attr_val = self.parse_attr_value()?;

            if attr_name == "xmlns" {
                if attr_val == XML_NS || attr_val == XMLNS_NS {
                    return Err(XmlDsigError::MalformedXml(
                        "default namespace cannot be bound to reserved xml/xmlns URI".into(),
                    ));
                }
                ns_decls.insert(None, attr_val);
            } else if let Some(prefix) = attr_name.strip_prefix("xmlns:") {
                validate_ncname(prefix)?;
                if prefix == "xmlns" {
                    return Err(XmlDsigError::MalformedXml(
                        "prefix 'xmlns' cannot be declared".into(),
                    ));
                }
                if prefix == "xml" {
                    if attr_val != XML_NS {
                        return Err(XmlDsigError::MalformedXml(
                            "prefix 'xml' must only bind to the XML namespace".into(),
                        ));
                    }
                } else {
                    if attr_val.is_empty() {
                        return Err(XmlDsigError::MalformedXml(format!(
                            "xmlns:{prefix} cannot have an empty namespace URI"
                        )));
                    }
                    if attr_val == XML_NS || attr_val == XMLNS_NS {
                        return Err(XmlDsigError::MalformedXml(format!(
                            "prefix '{prefix}' cannot bind to reserved xml/xmlns URI"
                        )));
                    }
                }
                ns_decls.insert(Some(prefix.to_owned()), attr_val);
            } else {
                raw_attrs.push((attr_name, attr_val));
            }
        };

        // Compute effective namespace scope for this element and its children.
        let mut current_ns = parent_ns.clone();
        for (k, v) in &ns_decls {
            if k.is_none() && v.is_empty() {
                current_ns.remove(&None);
            } else {
                current_ns.insert(k.clone(), v.clone());
            }
        }

        let element_ns = match &tag_prefix {
            Some(p) => Some(resolve_prefix(p, &current_ns)?),
            None => current_ns.get(&None).cloned(),
        };

        let mut attributes = Vec::with_capacity(raw_attrs.len());
        let mut seen_expanded: HashSet<(Option<String>, String)> = HashSet::new();
        for (raw_name, value) in raw_attrs {
            let (apfx, alocal) = split_qname(&raw_name)?;
            let ans = match &apfx {
                Some(p) => Some(resolve_prefix(p, &current_ns)?),
                None => None,
            };
            if !seen_expanded.insert((ans.clone(), alocal.clone())) {
                return Err(XmlDsigError::MalformedXml(format!(
                    "duplicate expanded attribute '{alocal}' on <{raw_tag}>"
                )));
            }
            attributes.push(XmlAttribute {
                prefix: apfx,
                local_name: alocal,
                namespace_uri: ans,
                value,
            });
        }

        let mut children = Vec::new();
        if !self_closing {
            loop {
                if self.is_eof() {
                    return Err(XmlDsigError::MalformedXml(format!(
                        "unclosed XML element <{raw_tag}>"
                    )));
                }
                if self.rest().starts_with("</") {
                    self.pos += 2;
                    let close_name = self.parse_name()?;
                    self.skip_whitespace();
                    if !self.rest().starts_with('>') {
                        return Err(XmlDsigError::MalformedXml(format!(
                            "expected '>' in closing tag </{close_name}>"
                        )));
                    }
                    self.pos += 1;
                    if close_name != raw_tag {
                        return Err(XmlDsigError::MalformedXml(format!(
                            "mismatched closing tag </{close_name}> for <{raw_tag}>"
                        )));
                    }
                    break;
                } else if self.rest().starts_with("<!--") {
                    let comment = self.parse_comment()?;
                    children.push(XmlNode::Comment(comment));
                } else if self.rest().starts_with("<![CDATA[") {
                    let cdata = self.parse_cdata()?;
                    push_text_node(&mut children, cdata);
                } else if self.rest().starts_with("<!") {
                    return Err(XmlDsigError::MalformedXml(
                        "DTD/DOCTYPE/ENTITY declarations are forbidden".into(),
                    ));
                } else if self.rest().starts_with("<?") {
                    let (target, data) = self.parse_pi()?;
                    children.push(XmlNode::ProcessingInstruction { target, data });
                } else if self.rest().starts_with('<') {
                    let child = self.parse_element(&current_ns, depth + 1)?;
                    children.push(XmlNode::Element(child));
                } else {
                    let text = self.parse_text()?;
                    push_text_node(&mut children, text);
                }
            }
        }

        Ok(XmlElement {
            prefix: tag_prefix,
            local_name: tag_local,
            namespace_uri: element_ns,
            ns_decls,
            attributes,
            children,
        })
    }

    fn parse_name(&mut self) -> Result<String, XmlDsigError> {
        let start = self.pos;
        let mut iter = self.rest().char_indices();
        let Some((_, first)) = iter.next() else {
            return Err(XmlDsigError::MalformedXml(
                "unexpected EOF while parsing XML name".into(),
            ));
        };
        if !is_xml_name_start_char(first) {
            return Err(XmlDsigError::MalformedXml(format!(
                "invalid XML name start character '{first}'"
            )));
        }
        let mut end = first.len_utf8();
        for (idx, ch) in iter {
            if is_xml_name_char(ch) {
                end = idx + ch.len_utf8();
            } else {
                break;
            }
        }
        self.pos = start + end;
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_attr_value(&mut self) -> Result<String, XmlDsigError> {
        let quote = match self.rest().as_bytes().first().copied() {
            Some(b'"') => '"',
            Some(b'\'') => '\'',
            _ => {
                return Err(XmlDsigError::MalformedXml(
                    "attribute value must be enclosed in quotes".into(),
                ));
            }
        };
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let Some(ch) = self.rest().chars().next() else {
                break;
            };
            if ch == quote {
                self.pos += 1;
                return Ok(out);
            }
            if ch == '<' {
                return Err(XmlDsigError::MalformedXml(
                    "unescaped '<' is not allowed inside attribute value".into(),
                ));
            }
            if ch == '&' {
                let decoded = self.parse_reference()?;
                out.push(decoded);
            } else {
                self.pos += ch.len_utf8();
                // XML 1.0 Section 3.3.3 attribute-value normalization: literal whitespace -> space.
                if matches!(ch, '\t' | '\n' | '\r') {
                    out.push(' ');
                } else {
                    out.push(ch);
                }
            }
        }
        Err(XmlDsigError::MalformedXml(
            "unterminated attribute value".into(),
        ))
    }

    fn parse_text(&mut self) -> Result<String, XmlDsigError> {
        let mut out = String::new();
        while !self.is_eof() {
            let Some(ch) = self.rest().chars().next() else {
                break;
            };
            if ch == '<' {
                break;
            }
            if ch == '&' {
                let decoded = self.parse_reference()?;
                out.push(decoded);
            } else {
                if ch == ']' && self.rest().starts_with("]]>") {
                    return Err(XmlDsigError::MalformedXml(
                        "literal ']]>' is forbidden in XML character data".into(),
                    ));
                }
                self.pos += ch.len_utf8();
                out.push(ch);
            }
        }
        Ok(out)
    }

    fn parse_reference(&mut self) -> Result<char, XmlDsigError> {
        if !self.rest().starts_with('&') {
            return Err(XmlDsigError::MalformedXml("expected '&'".into()));
        }
        self.pos += 1;
        let Some(semi) = self.rest().find(';') else {
            return Err(XmlDsigError::MalformedXml(
                "unterminated XML character/entity reference".into(),
            ));
        };
        if semi == 0 || semi > 32 {
            return Err(XmlDsigError::MalformedXml(
                "invalid XML character/entity reference".into(),
            ));
        }
        let body = &self.rest()[..semi];
        self.pos += semi + 1;
        match body {
            "lt" => Ok('<'),
            "gt" => Ok('>'),
            "amp" => Ok('&'),
            "quot" => Ok('"'),
            "apos" => Ok('\''),
            _ if body.starts_with("#x") => {
                let hex = &body[2..];
                if hex.is_empty() {
                    return Err(XmlDsigError::MalformedXml(
                        "empty hexadecimal character reference".into(),
                    ));
                }
                let cp = u32::from_str_radix(hex, 16).map_err(|_| {
                    XmlDsigError::MalformedXml(format!(
                        "invalid hex character reference '&{body};'"
                    ))
                })?;
                validate_xml_char_codepoint(cp)
            }
            _ if body.starts_with('#') => {
                let dec = &body[1..];
                if dec.is_empty() {
                    return Err(XmlDsigError::MalformedXml(
                        "empty decimal character reference".into(),
                    ));
                }
                let cp = dec.parse::<u32>().map_err(|_| {
                    XmlDsigError::MalformedXml(format!(
                        "invalid decimal character reference '&{body};'"
                    ))
                })?;
                validate_xml_char_codepoint(cp)
            }
            other => Err(XmlDsigError::MalformedXml(format!(
                "unsupported or custom XML entity reference '&{other};'"
            ))),
        }
    }
}

fn push_text_node(children: &mut Vec<XmlNode>, text: String) {
    if text.is_empty() {
        return;
    }
    if let Some(XmlNode::Text(prev)) = children.last_mut() {
        prev.push_str(&text);
    } else {
        children.push(XmlNode::Text(text));
    }
}

fn validate_xml_char_codepoint(cp: u32) -> Result<char, XmlDsigError> {
    let valid = cp == 0x9
        || cp == 0xA
        || cp == 0xD
        || (0x20..=0xD7FF).contains(&cp)
        || (0xE000..=0xFFFD).contains(&cp)
        || (0x10000..=0x10FFFF).contains(&cp);
    if !valid {
        return Err(XmlDsigError::MalformedXml(format!(
            "disallowed XML 1.0 character codepoint U+{cp:04X}"
        )));
    }
    char::from_u32(cp).ok_or_else(|| {
        XmlDsigError::MalformedXml(format!("invalid Unicode scalar value U+{cp:04X}"))
    })
}

fn is_xml_name_start_char(c: char) -> bool {
    c == ':'
        || c == '_'
        || c.is_ascii_alphabetic()
        || matches!(
            c as u32,
            0xC0..=0xD6
                | 0xD8..=0xF6
                | 0xF8..=0x2FF
                | 0x370..=0x37D
                | 0x37F..=0x1FFF
                | 0x200C..=0x200D
                | 0x2070..=0x218F
                | 0x2C00..=0x2FEF
                | 0x3001..=0xD7FF
                | 0xF900..=0xFDCF
                | 0xFDF0..=0xFFFD
                | 0x10000..=0xEFFFF
        )
}

fn is_xml_name_char(c: char) -> bool {
    is_xml_name_start_char(c)
        || c == '-'
        || c == '.'
        || c.is_ascii_digit()
        || matches!(
            c as u32,
            0xB7 | 0x0300..=0x036F | 0x203F..=0x2040
        )
}

fn validate_ncname(name: &str) -> Result<(), XmlDsigError> {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(XmlDsigError::MalformedXml("empty XML NCName".into()));
    };
    if first == ':' || !is_xml_name_start_char(first) {
        return Err(XmlDsigError::MalformedXml(format!(
            "invalid XML NCName '{name}'"
        )));
    }
    for ch in chars {
        if ch == ':' || !is_xml_name_char(ch) {
            return Err(XmlDsigError::MalformedXml(format!(
                "invalid XML NCName '{name}'"
            )));
        }
    }
    Ok(())
}

fn split_qname(qname: &str) -> Result<(Option<String>, String), XmlDsigError> {
    if let Some((pfx, local)) = qname.split_once(':') {
        validate_ncname(pfx)?;
        validate_ncname(local)?;
        Ok((Some(pfx.to_owned()), local.to_owned()))
    } else {
        validate_ncname(qname)?;
        Ok((None, qname.to_owned()))
    }
}

fn resolve_prefix(
    prefix: &str,
    scope: &BTreeMap<Option<String>, String>,
) -> Result<String, XmlDsigError> {
    if prefix == "xml" {
        return Ok(XML_NS.to_owned());
    }
    scope.get(&Some(prefix.to_owned())).cloned().ok_or_else(|| {
        XmlDsigError::MalformedXml(format!("unbound XML namespace prefix '{prefix}'"))
    })
}

// ============================================================================
// W3C XML Canonicalization (Exclusive C14N 1.0 & Inclusive C14N 1.0)
// ============================================================================

/// Canonicalizes an element subtree (given its ancestor chain from root down to parent)
/// using Exclusive or Inclusive C14N, optionally omitting a specific enveloped `<ds:Signature>`
/// element node (compared by safe pointer identity `std::ptr::eq`).
#[must_use]
pub fn canonicalize_element(
    target: &XmlElement,
    ancestors: &[&XmlElement],
    algorithm: C14nAlgorithm,
    inclusive_prefixes: &BTreeSet<Option<String>>,
    skip_signature: Option<&XmlElement>,
) -> Vec<u8> {
    // Accumulate effective namespace bindings from ancestors.
    let mut parent_in_scope: BTreeMap<Option<String>, String> = BTreeMap::new();
    for anc in ancestors {
        apply_ns_decls(&mut parent_in_scope, &anc.ns_decls);
    }

    // For Inclusive C14N 1.0 Section 2.4, inherit xml:* attributes (xml:lang, xml:space, xml:base)
    // from ancestors onto the canonicalization root if not already declared on target.
    let mut inherited_xml_attrs: BTreeMap<String, XmlAttribute> = BTreeMap::new();
    if !algorithm.is_exclusive() {
        for anc in ancestors {
            for attr in &anc.attributes {
                if attr.namespace_uri.as_deref() == Some(XML_NS) && attr.local_name != "id" {
                    inherited_xml_attrs.insert(attr.local_name.clone(), attr.clone());
                }
            }
        }
    }

    let rendered_ns: BTreeMap<Option<String>, String> = BTreeMap::new();
    let mut out = String::new();
    c14n_write_element(
        target,
        &parent_in_scope,
        &rendered_ns,
        algorithm,
        inclusive_prefixes,
        skip_signature,
        Some(&inherited_xml_attrs),
        &mut out,
    );
    out.into_bytes()
}

fn apply_ns_decls(
    scope: &mut BTreeMap<Option<String>, String>,
    decls: &BTreeMap<Option<String>, String>,
) {
    for (k, v) in decls {
        if k.is_none() && v.is_empty() {
            scope.remove(&None);
        } else if k.as_deref() != Some("xml") {
            scope.insert(k.clone(), v.clone());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn c14n_write_element(
    el: &XmlElement,
    parent_in_scope: &BTreeMap<Option<String>, String>,
    rendered_ns: &BTreeMap<Option<String>, String>,
    algorithm: C14nAlgorithm,
    inclusive_prefixes: &BTreeSet<Option<String>>,
    skip_signature: Option<&XmlElement>,
    inherited_xml_attrs: Option<&BTreeMap<String, XmlAttribute>>,
    out: &mut String,
) {
    if let Some(skip) = skip_signature
        && std::ptr::eq(el, skip)
    {
        return;
    }

    let mut current_in_scope = parent_in_scope.clone();
    apply_ns_decls(&mut current_in_scope, &el.ns_decls);

    // Determine which namespace declarations to emit on this element.
    let mut to_render: BTreeMap<Option<String>, String> = BTreeMap::new();
    let mut next_rendered = rendered_ns.clone();

    if algorithm.is_exclusive() {
        let mut candidate_keys: BTreeSet<Option<String>> = BTreeSet::new();
        // Visibly utilized by element name.
        candidate_keys.insert(el.prefix.clone());
        // Visibly utilized by prefixed attributes (excluding xml:*).
        for attr in &el.attributes {
            if let Some(pfx) = &attr.prefix
                && pfx != "xml"
            {
                candidate_keys.insert(Some(pfx.clone()));
            }
        }
        // InclusiveNamespaces PrefixList entries.
        for inc in inclusive_prefixes {
            if inc.is_none() {
                if current_in_scope.contains_key(&None) || rendered_ns.contains_key(&None) {
                    candidate_keys.insert(None);
                }
            } else if current_in_scope.contains_key(inc) {
                candidate_keys.insert(inc.clone());
            }
        }

        for key in candidate_keys {
            if key.as_deref() == Some("xml") {
                continue;
            }
            let cur_val = current_in_scope.get(&key).map(String::as_str).unwrap_or("");
            let prev_val = rendered_ns.get(&key).map(String::as_str).unwrap_or("");
            if cur_val != prev_val {
                if key.is_none() {
                    if cur_val.is_empty() {
                        to_render.insert(None, String::new());
                        next_rendered.remove(&None);
                    } else {
                        to_render.insert(None, cur_val.to_owned());
                        next_rendered.insert(None, cur_val.to_owned());
                    }
                } else if !cur_val.is_empty() {
                    to_render.insert(key.clone(), cur_val.to_owned());
                    next_rendered.insert(key, cur_val.to_owned());
                }
            }
        }
    } else {
        // Inclusive C14N 1.0: render every in-scope namespace whose binding differs from rendered_ns.
        let cur_default = current_in_scope
            .get(&None)
            .map(String::as_str)
            .unwrap_or("");
        let prev_default = rendered_ns.get(&None).map(String::as_str).unwrap_or("");
        if cur_default != prev_default {
            if cur_default.is_empty() {
                to_render.insert(None, String::new());
                next_rendered.remove(&None);
            } else {
                to_render.insert(None, cur_default.to_owned());
                next_rendered.insert(None, cur_default.to_owned());
            }
        }
        for (k, v) in &current_in_scope {
            if k.is_none() || k.as_deref() == Some("xml") {
                continue;
            }
            if rendered_ns.get(k).map(String::as_str) != Some(v.as_str()) {
                to_render.insert(k.clone(), v.clone());
                next_rendered.insert(k.clone(), v.clone());
            }
        }
    }

    let qname = el.qname();
    out.push('<');
    out.push_str(&qname);

    // Emit namespace declarations: default namespace first (None < Some(_)), then lexicographically by prefix.
    for (k, v) in &to_render {
        match k {
            None => {
                out.push_str(" xmlns=\"");
                push_c14n_attr_value(out, v);
                out.push('"');
            }
            Some(pfx) => {
                out.push_str(" xmlns:");
                out.push_str(pfx);
                out.push_str("=\"");
                push_c14n_attr_value(out, v);
                out.push('"');
            }
        }
    }

    // Collect regular attributes (plus inherited xml:* attributes on Inclusive C14N root).
    let mut attrs: Vec<&XmlAttribute> = el.attributes.iter().collect();
    if let Some(inherited) = inherited_xml_attrs {
        for (local, inh_attr) in inherited {
            let already_present = el
                .attributes
                .iter()
                .any(|a| a.namespace_uri.as_deref() == Some(XML_NS) && &a.local_name == local);
            if !already_present {
                attrs.push(inh_attr);
            }
        }
    }

    // Sort attributes by (namespace_uri.unwrap_or(""), local_name).
    attrs.sort_by(|a, b| {
        let a_ns = a.namespace_uri.as_deref().unwrap_or("");
        let b_ns = b.namespace_uri.as_deref().unwrap_or("");
        a_ns.as_bytes()
            .cmp(b_ns.as_bytes())
            .then_with(|| a.local_name.as_bytes().cmp(b.local_name.as_bytes()))
    });

    for attr in attrs {
        out.push(' ');
        if let Some(pfx) = &attr.prefix {
            out.push_str(pfx);
            out.push(':');
        }
        out.push_str(&attr.local_name);
        out.push_str("=\"");
        push_c14n_attr_value(out, &attr.value);
        out.push('"');
    }

    out.push('>');

    for node in &el.children {
        match node {
            XmlNode::Element(child) => {
                c14n_write_element(
                    child,
                    &current_in_scope,
                    &next_rendered,
                    algorithm,
                    inclusive_prefixes,
                    skip_signature,
                    None,
                    out,
                );
            }
            XmlNode::Text(text) => push_c14n_text(out, text),
            XmlNode::Comment(comment) => {
                if algorithm.with_comments() {
                    out.push_str("<!--");
                    out.push_str(comment);
                    out.push_str("-->");
                }
            }
            XmlNode::ProcessingInstruction { target, data } => {
                out.push_str("<?");
                out.push_str(target);
                if !data.is_empty() {
                    out.push(' ');
                    out.push_str(data);
                }
                out.push_str("?>");
            }
        }
    }

    out.push_str("</");
    out.push_str(&qname);
    out.push('>');
}

fn push_c14n_attr_value(out: &mut String, val: &str) {
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn push_c14n_text(out: &mut String, val: &str) {
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            other => out.push(other),
        }
    }
}

fn parse_inclusive_prefixes(el: &XmlElement) -> BTreeSet<Option<String>> {
    let mut set = BTreeSet::new();
    for child in el.child_elements_named(EC_NS, "InclusiveNamespaces") {
        if let Some(list) = child.attr("PrefixList") {
            for token in list.split_ascii_whitespace() {
                if token == "#default" {
                    set.insert(None);
                } else if !token.is_empty() {
                    set.insert(Some(token.to_owned()));
                }
            }
        }
    }
    set
}

// ============================================================================
// X.509 Certificate Parsing & Cryptographic Signature Verification
// ============================================================================

/// Decodes an X.509 certificate from PEM (`-----BEGIN CERTIFICATE-----`) or raw base64 DER.
pub fn decode_x509_cert_der(pem_or_b64: &str) -> Result<Vec<u8>, XmlDsigError> {
    let trimmed = pem_or_b64.trim();
    if trimmed.is_empty() {
        return Err(XmlDsigError::MissingCertificate);
    }

    let b64_only = if trimmed.contains("-----BEGIN") {
        let mut inside = false;
        let mut finished = false;
        let mut buf = String::new();
        for line in trimmed.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN CERTIFICATE-----") {
                if inside || finished {
                    return Err(XmlDsigError::InvalidCertificate(
                        "unexpected multiple PEM certificate headers".into(),
                    ));
                }
                inside = true;
                continue;
            }
            if l.starts_with("-----END CERTIFICATE-----") {
                if !inside {
                    return Err(XmlDsigError::InvalidCertificate(
                        "unexpected PEM END marker".into(),
                    ));
                }
                inside = false;
                finished = true;
                continue;
            }
            if inside {
                for ch in l.chars() {
                    if !ch.is_ascii_whitespace() {
                        buf.push(ch);
                    }
                }
            } else if !l.is_empty() {
                return Err(XmlDsigError::InvalidCertificate(
                    "unexpected content outside PEM certificate block".into(),
                ));
            }
        }
        if inside || !finished {
            return Err(XmlDsigError::InvalidCertificate(
                "incomplete PEM certificate block".into(),
            ));
        }
        buf
    } else {
        trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect()
    };

    if b64_only.is_empty() {
        return Err(XmlDsigError::InvalidCertificate(
            "certificate contains no base64 data".into(),
        ));
    }

    let der = STANDARD
        .decode(&b64_only)
        .map_err(|e| XmlDsigError::InvalidCertificate(format!("invalid base64: {e}")))?;

    // Validate ASN.1 X.509 certificate structure immediately.
    let (rem, _) = x509_parser::certificate::X509Certificate::from_der(&der)
        .map_err(|e| XmlDsigError::InvalidCertificate(format!("invalid X.509 DER: {e}")))?;
    if !rem.is_empty() {
        return Err(XmlDsigError::InvalidCertificate(
            "trailing bytes after X.509 DER certificate".into(),
        ));
    }
    Ok(der)
}

fn verify_signature_bytes(
    cert_der: &[u8],
    alg: SignatureAlgorithm,
    signed_info_c14n: &[u8],
    sig_bytes: &[u8],
) -> Result<(), XmlDsigError> {
    let (rem, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| XmlDsigError::InvalidCertificate(format!("invalid X.509 DER: {e}")))?;
    if !rem.is_empty() {
        return Err(XmlDsigError::InvalidCertificate(
            "trailing bytes after X.509 DER certificate".into(),
        ));
    }
    let now_asn1 =
        x509_parser::time::ASN1Time::from_timestamp(Utc::now().timestamp()).map_err(|_| {
            XmlDsigError::InvalidCertificate("failed to compute current ASN.1 time".into())
        })?;
    if !cert.validity().is_valid_at(now_asn1) {
        return Err(XmlDsigError::InvalidCertificate(
            "IdP X.509 certificate is expired or not yet valid".into(),
        ));
    }
    let spki_der = cert.tbs_certificate.subject_pki.raw;

    match alg {
        SignatureAlgorithm::RsaSha1
        | SignatureAlgorithm::RsaSha256
        | SignatureAlgorithm::RsaSha384
        | SignatureAlgorithm::RsaSha512 => {
            verify_rsa_signature(spki_der, alg, signed_info_c14n, sig_bytes)
        }
        SignatureAlgorithm::EcdsaSha256 => {
            verify_p256_signature(spki_der, signed_info_c14n, sig_bytes)
        }
    }
}

fn verify_rsa_signature(
    spki_der: &[u8],
    alg: SignatureAlgorithm,
    signed_info_c14n: &[u8],
    sig_bytes: &[u8],
) -> Result<(), XmlDsigError> {
    let pub_key = RsaPublicKey::from_public_key_der(spki_der).map_err(|e| {
        XmlDsigError::SignatureInvalid(format!(
            "certificate does not contain a valid RSA public key: {e}"
        ))
    })?;
    if pub_key.size().saturating_mul(8) < MIN_RSA_BITS {
        return Err(XmlDsigError::InvalidCertificate(format!(
            "RSA public key size {} bits is below minimum {MIN_RSA_BITS} bits",
            pub_key.size().saturating_mul(8)
        )));
    }
    let sig = RsaSignature::try_from(sig_bytes)
        .map_err(|e| XmlDsigError::SignatureInvalid(format!("malformed RSA signature: {e}")))?;
    let res = match alg {
        SignatureAlgorithm::RsaSha1 => {
            let vk = RsaVerifyingKey::<Sha1>::new(pub_key);
            rsa::signature::Verifier::verify(&vk, signed_info_c14n, &sig)
        }
        SignatureAlgorithm::RsaSha256 => {
            let vk = RsaVerifyingKey::<Sha256>::new(pub_key);
            rsa::signature::Verifier::verify(&vk, signed_info_c14n, &sig)
        }
        SignatureAlgorithm::RsaSha384 => {
            let vk = RsaVerifyingKey::<Sha384>::new(pub_key);
            rsa::signature::Verifier::verify(&vk, signed_info_c14n, &sig)
        }
        SignatureAlgorithm::RsaSha512 => {
            let vk = RsaVerifyingKey::<Sha512>::new(pub_key);
            rsa::signature::Verifier::verify(&vk, signed_info_c14n, &sig)
        }
        SignatureAlgorithm::EcdsaSha256 => {
            return Err(XmlDsigError::UnsupportedAlgorithm(
                "ECDSA algorithm passed to RSA verifier".into(),
            ));
        }
    };
    res.map_err(|e| XmlDsigError::SignatureInvalid(format!("RSA verify failed: {e}")))
}

fn verify_p256_signature(
    spki_der: &[u8],
    signed_info_c14n: &[u8],
    sig_bytes: &[u8],
) -> Result<(), XmlDsigError> {
    let vk = P256VerifyingKey::from_public_key_der(spki_der).map_err(|e| {
        XmlDsigError::SignatureInvalid(format!(
            "certificate does not contain a valid P-256 ECDSA public key: {e}"
        ))
    })?;
    // RFC 4050 / RFC 6931 specify raw IEEE P1363 r||s (64 bytes for P-256);
    // fall back to ASN.1 DER if not 64 bytes.
    let sig = if sig_bytes.len() == 64 {
        P256Signature::from_slice(sig_bytes).map_err(|e| {
            XmlDsigError::SignatureInvalid(format!("malformed P-256 raw signature: {e}"))
        })?
    } else {
        P256Signature::from_der(sig_bytes).map_err(|e| {
            XmlDsigError::SignatureInvalid(format!(
                "malformed P-256 ECDSA signature (neither 64-byte raw nor DER): {e}"
            ))
        })?
    };
    vk.verify(signed_info_c14n, &sig)
        .map_err(|e| XmlDsigError::SignatureInvalid(format!("ECDSA verify failed: {e}")))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_b64_ignoring_ws(raw: &str) -> Result<Vec<u8>, XmlDsigError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(XmlDsigError::InvalidStructure(
            "empty base64 value in XML-DSig".into(),
        ));
    }
    STANDARD
        .decode(&cleaned)
        .map_err(|e| XmlDsigError::InvalidStructure(format!("invalid base64 in XML-DSig: {e}")))
}

// ============================================================================
// Core Enveloped XML-DSig Verification & XSW-Resistant SAML Entrypoints
// ============================================================================

/// Verifies a single direct-child enveloped `<ds:Signature>` over `target`.
fn verify_enveloped_signature(
    target: &XmlElement,
    target_ancestors: &[&XmlElement],
    signature: &XmlElement,
    trusted_cert_der: &[u8],
) -> Result<(), XmlDsigError> {
    let target_id = target.attr("ID").filter(|s| !s.is_empty()).ok_or_else(|| {
        XmlDsigError::InvalidStructure(format!(
            "signed element <{}> is missing a non-empty ID attribute",
            target.qname()
        ))
    })?;

    // Check embedded <ds:X509Certificate> if present in <ds:KeyInfo>.
    let mut embedded_certs = Vec::new();
    for key_info in signature.child_elements_named(DS_NS, "KeyInfo") {
        for x509_data in key_info.child_elements_named(DS_NS, "X509Data") {
            for x509_cert in x509_data.child_elements_named(DS_NS, "X509Certificate") {
                let Some(txt) = x509_cert.trimmed_text() else {
                    return Err(XmlDsigError::CertificateMismatch);
                };
                let der =
                    decode_b64_ignoring_ws(&txt).map_err(|_| XmlDsigError::CertificateMismatch)?;
                embedded_certs.push(der);
            }
        }
    }
    if !embedded_certs.is_empty()
        && !embedded_certs
            .iter()
            .any(|der| constant_time_eq(der, trusted_cert_der))
    {
        return Err(XmlDsigError::CertificateMismatch);
    }

    // Require exactly one <ds:SignedInfo> and one <ds:SignatureValue>.
    let signed_infos: Vec<&XmlElement> = signature
        .child_elements_named(DS_NS, "SignedInfo")
        .collect();
    if signed_infos.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:Signature> must contain exactly one <ds:SignedInfo>".into(),
        ));
    }
    let signed_info = signed_infos[0];

    let sig_values: Vec<&XmlElement> = signature
        .child_elements_named(DS_NS, "SignatureValue")
        .collect();
    if sig_values.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:Signature> must contain exactly one <ds:SignatureValue>".into(),
        ));
    }
    let sig_value_bytes = decode_b64_ignoring_ws(&sig_values[0].text_content())?;

    // CanonicalizationMethod
    let c14n_methods: Vec<&XmlElement> = signed_info
        .child_elements_named(DS_NS, "CanonicalizationMethod")
        .collect();
    if c14n_methods.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:SignedInfo> must contain exactly one <ds:CanonicalizationMethod>".into(),
        ));
    }
    let c14n_uri = c14n_methods[0].attr("Algorithm").ok_or_else(|| {
        XmlDsigError::InvalidStructure("<ds:CanonicalizationMethod> missing Algorithm".into())
    })?;
    let signed_info_c14n_alg = C14nAlgorithm::from_uri(c14n_uri)?;
    let signed_info_inc_prefixes = parse_inclusive_prefixes(c14n_methods[0]);

    // SignatureMethod
    let sig_methods: Vec<&XmlElement> = signed_info
        .child_elements_named(DS_NS, "SignatureMethod")
        .collect();
    if sig_methods.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:SignedInfo> must contain exactly one <ds:SignatureMethod>".into(),
        ));
    }
    let sig_alg_uri = sig_methods[0].attr("Algorithm").ok_or_else(|| {
        XmlDsigError::InvalidStructure("<ds:SignatureMethod> missing Algorithm".into())
    })?;
    let sig_alg = SignatureAlgorithm::from_uri(sig_alg_uri)?;

    // Reference: SAML 2.0 Core Section 5.4.2 mandates exactly one same-document Reference
    // targeting the signed element's ID attribute.
    let references: Vec<&XmlElement> = signed_info
        .child_elements_named(DS_NS, "Reference")
        .collect();
    if references.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:SignedInfo> must contain exactly one <ds:Reference>".into(),
        ));
    }
    let reference = references[0];

    let ref_uri = reference.attr("URI").ok_or_else(|| {
        XmlDsigError::InvalidStructure("<ds:Reference> missing URI attribute".into())
    })?;
    let Some(ref_id) = ref_uri.strip_prefix('#') else {
        return Err(XmlDsigError::InvalidStructure(format!(
            "<ds:Reference> URI '{ref_uri}' must be a same-document '#ID' reference"
        )));
    };
    if ref_id != target_id {
        return Err(XmlDsigError::InvalidStructure(format!(
            "<ds:Reference> URI '#{ref_id}' does not match target element ID '{target_id}'"
        )));
    }

    // Transforms: require enveloped-signature transform + optional C14N transform; reject unknowns.
    let transforms_elems: Vec<&XmlElement> = reference
        .child_elements_named(DS_NS, "Transforms")
        .collect();
    if transforms_elems.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:Reference> must contain exactly one <ds:Transforms>".into(),
        ));
    }
    let mut saw_enveloped = false;
    let mut ref_c14n_alg: Option<C14nAlgorithm> = None;
    let mut ref_inc_prefixes = BTreeSet::new();
    for transform in transforms_elems[0].child_elements_named(DS_NS, "Transform") {
        let alg = transform.attr("Algorithm").ok_or_else(|| {
            XmlDsigError::InvalidStructure("<ds:Transform> missing Algorithm".into())
        })?;
        if alg == TRANSFORM_ENVELOPED_SIGNATURE {
            if saw_enveloped {
                return Err(XmlDsigError::InvalidStructure(
                    "duplicate enveloped-signature transform".into(),
                ));
            }
            saw_enveloped = true;
        } else {
            let c14n = C14nAlgorithm::from_uri(alg)?;
            if ref_c14n_alg.is_some() {
                return Err(XmlDsigError::InvalidStructure(
                    "multiple canonicalization transforms in <ds:Transforms>".into(),
                ));
            }
            ref_c14n_alg = Some(c14n);
            ref_inc_prefixes = parse_inclusive_prefixes(transform);
        }
    }
    if !saw_enveloped {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:Reference> must include the enveloped-signature transform".into(),
        ));
    }
    let effective_ref_c14n = ref_c14n_alg.unwrap_or(C14nAlgorithm::InclusiveOmitComments);

    // DigestMethod & DigestValue
    let digest_methods: Vec<&XmlElement> = reference
        .child_elements_named(DS_NS, "DigestMethod")
        .collect();
    if digest_methods.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:Reference> must contain exactly one <ds:DigestMethod>".into(),
        ));
    }
    let digest_alg_uri = digest_methods[0].attr("Algorithm").ok_or_else(|| {
        XmlDsigError::InvalidStructure("<ds:DigestMethod> missing Algorithm".into())
    })?;
    let digest_alg = DigestAlgorithm::from_uri(digest_alg_uri)?;

    let digest_values: Vec<&XmlElement> = reference
        .child_elements_named(DS_NS, "DigestValue")
        .collect();
    if digest_values.len() != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<ds:Reference> must contain exactly one <ds:DigestValue>".into(),
        ));
    }
    let expected_digest = decode_b64_ignoring_ws(&digest_values[0].text_content())?;

    // 1. Canonicalize referenced target element (omitting this enveloped <ds:Signature>) and verify digest.
    let target_c14n = canonicalize_element(
        target,
        target_ancestors,
        effective_ref_c14n,
        &ref_inc_prefixes,
        Some(signature),
    );
    let actual_digest = digest_alg.compute(&target_c14n);
    if !constant_time_eq(&actual_digest, &expected_digest) {
        return Err(XmlDsigError::DigestMismatch);
    }

    // 2. Canonicalize <ds:SignedInfo> and cryptographically verify <ds:SignatureValue>.
    let mut signed_info_ancestors = Vec::with_capacity(target_ancestors.len() + 2);
    signed_info_ancestors.extend_from_slice(target_ancestors);
    signed_info_ancestors.push(target);
    signed_info_ancestors.push(signature);
    let signed_info_c14n = canonicalize_element(
        signed_info,
        &signed_info_ancestors,
        signed_info_c14n_alg,
        &signed_info_inc_prefixes,
        None,
    );

    verify_signature_bytes(
        trusted_cert_der,
        sig_alg,
        &signed_info_c14n,
        &sig_value_bytes,
    )
}

fn count_elements_named(el: &XmlElement, ns: &str, local: &str) -> usize {
    let mut count = usize::from(el.is_named(ns, local));
    for child in el.child_elements() {
        count += count_elements_named(child, ns, local);
    }
    count
}

/// Verified SAML 2.0 Response result containing the exact verified `<saml:Assertion>` subtree.
#[derive(Debug)]
pub struct VerifiedSamlResponse<'a> {
    pub response: &'a XmlElement,
    pub assertion: &'a XmlElement,
    pub response_signed: bool,
    pub assertion_signed: bool,
}

/// Cryptographically verifies XML-DSig on a parsed SAML 2.0 `<samlp:Response>` document against
/// `idp_certificate_pem`, defeating XSW attacks and returning the exact verified `<saml:Assertion>`.
pub fn verify_saml_response<'a>(
    doc: &'a XmlDocument,
    idp_certificate_pem: &str,
) -> Result<VerifiedSamlResponse<'a>, XmlDsigError> {
    let trusted_cert_der = decode_x509_cert_der(idp_certificate_pem)?;

    let response = &doc.root;
    if !response.is_named(SAMLP_NS, "Response") {
        return Err(XmlDsigError::InvalidStructure(format!(
            "SAMLResponse root element must be <samlp:Response> in '{SAMLP_NS}', got <{}>",
            response.qname()
        )));
    }

    // XSW defense: reject any document containing != 1 <saml:Assertion> anywhere in the tree,
    // and require that single <saml:Assertion> to be a direct child of <samlp:Response>.
    let total_assertions = count_elements_named(response, SAML_NS, "Assertion");
    let direct_assertions: Vec<&XmlElement> = response
        .child_elements_named(SAML_NS, "Assertion")
        .collect();
    if direct_assertions.is_empty() {
        return Err(XmlDsigError::InvalidStructure(
            "SAMLResponse does not contain a direct child <saml:Assertion>".into(),
        ));
    }
    if direct_assertions.len() > 1 || total_assertions != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "SAMLResponse must contain exactly one <saml:Assertion> element (XSW rejected)".into(),
        ));
    }
    let assertion = direct_assertions[0];

    let resp_sigs: Vec<&XmlElement> = response.child_elements_named(DS_NS, "Signature").collect();
    let assert_sigs: Vec<&XmlElement> =
        assertion.child_elements_named(DS_NS, "Signature").collect();

    if resp_sigs.len() > 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<samlp:Response> contains multiple <ds:Signature> elements".into(),
        ));
    }
    if assert_sigs.len() > 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<saml:Assertion> contains multiple <ds:Signature> elements".into(),
        ));
    }

    if resp_sigs.is_empty() && assert_sigs.is_empty() {
        return Err(XmlDsigError::MissingSignature(
            "neither <samlp:Response> nor <saml:Assertion> contains a direct child <ds:Signature>"
                .into(),
        ));
    }

    // If Response has a signature, it MUST verify.
    let mut response_signed = false;
    if let Some(sig) = resp_sigs.first() {
        verify_enveloped_signature(response, &[], sig, &trusted_cert_der)?;
        response_signed = true;
    }

    // If Assertion has a signature, it MUST ALSO verify (handles both assertion-only and dual-signed).
    let mut assertion_signed = false;
    if let Some(sig) = assert_sigs.first() {
        verify_enveloped_signature(assertion, &[response], sig, &trusted_cert_der)?;
        assertion_signed = true;
    }

    Ok(VerifiedSamlResponse {
        response,
        assertion,
        response_signed,
        assertion_signed,
    })
}

/// Cryptographically verifies a standalone SAML 2.0 `<saml:Assertion>` document (RFC 7522)
/// against `trusted_certificate_pem`, returning the exact verified `<saml:Assertion>` element.
pub fn verify_saml_assertion<'a>(
    doc: &'a XmlDocument,
    trusted_certificate_pem: &str,
) -> Result<&'a XmlElement, XmlDsigError> {
    let trusted_cert_der = decode_x509_cert_der(trusted_certificate_pem)?;

    let assertion = &doc.root;
    if !assertion.is_named(SAML_NS, "Assertion") {
        return Err(XmlDsigError::InvalidStructure(format!(
            "SAML bearer root element must be <saml:Assertion> in '{SAML_NS}', got <{}>",
            assertion.qname()
        )));
    }
    if count_elements_named(assertion, SAML_NS, "Assertion") != 1 {
        return Err(XmlDsigError::InvalidStructure(
            "nested <saml:Assertion> elements are not allowed (XSW rejected)".into(),
        ));
    }

    let sigs: Vec<&XmlElement> = assertion.child_elements_named(DS_NS, "Signature").collect();
    if sigs.is_empty() {
        return Err(XmlDsigError::MissingSignature(
            "<saml:Assertion> does not contain a direct child <ds:Signature>".into(),
        ));
    }
    if sigs.len() > 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<saml:Assertion> contains multiple <ds:Signature> elements".into(),
        ));
    }

    verify_enveloped_signature(assertion, &[], sigs[0], &trusted_cert_der)?;
    Ok(assertion)
}

/// Cryptographically verifies a SAML 2.0 `<samlp:LogoutRequest>` document against
/// `idp_certificate_pem`, returning the exact verified `<samlp:LogoutRequest>` element.
pub fn verify_saml_logout_request<'a>(
    doc: &'a XmlDocument,
    idp_certificate_pem: &str,
) -> Result<&'a XmlElement, XmlDsigError> {
    let trusted_cert_der = decode_x509_cert_der(idp_certificate_pem)?;

    let logout_req = &doc.root;
    if !logout_req.is_named(SAMLP_NS, "LogoutRequest") {
        return Err(XmlDsigError::InvalidStructure(format!(
            "SAMLRequest root element must be <samlp:LogoutRequest> in '{SAMLP_NS}', got <{}>",
            logout_req.qname()
        )));
    }

    let sigs: Vec<&XmlElement> = logout_req
        .child_elements_named(DS_NS, "Signature")
        .collect();
    if sigs.is_empty() {
        return Err(XmlDsigError::MissingSignature(
            "<samlp:LogoutRequest> does not contain a direct child <ds:Signature>".into(),
        ));
    }
    if sigs.len() > 1 {
        return Err(XmlDsigError::InvalidStructure(
            "<samlp:LogoutRequest> contains multiple <ds:Signature> elements".into(),
        ));
    }

    verify_enveloped_signature(logout_req, &[], sigs[0], &trusted_cert_der)?;
    Ok(logout_req)
}

// ============================================================================
// SAML Claim Extraction Strictly from Verified DOM Subtrees
// ============================================================================

/// Extracts SAML `<saml:AttributeStatement>/<saml:Attribute>` values strictly from a verified
/// `<saml:Assertion>` DOM element.
#[must_use]
pub fn extract_saml_attributes_from_assertion(
    assertion: &XmlElement,
) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    for stmt in assertion.child_elements_named(SAML_NS, "AttributeStatement") {
        for attr in stmt.child_elements_named(SAML_NS, "Attribute") {
            let Some(name) = attr.attr("Name").filter(|s| !s.is_empty()) else {
                continue;
            };
            let values: Vec<String> = attr
                .child_elements_named(SAML_NS, "AttributeValue")
                .filter_map(XmlElement::trimmed_text)
                .collect();
            if values.is_empty() {
                continue;
            }
            let entry = if values.len() == 1 {
                serde_json::Value::String(values[0].clone())
            } else {
                serde_json::Value::Array(
                    values.into_iter().map(serde_json::Value::String).collect(),
                )
            };
            map.insert(name.to_owned(), entry);
        }
    }
    map
}

// ============================================================================
// Bounded In-Memory SAML Assertion-ID Replay Cache
// ============================================================================

/// Bounded in-memory replay cache rejecting duplicate `(scope_or_issuer, assertion_id)`
/// pairs until the assertion's `NotOnOrAfter` timestamp passes.
#[derive(Debug)]
pub struct SamlAssertionReplayCache {
    max_entries: usize,
    entries: Mutex<HashMap<(String, String), DateTime<Utc>>>,
}

impl Default for SamlAssertionReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SamlAssertionReplayCache {
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_REPLAY_CACHE_CAPACITY)
    }

    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Checks whether `(scope, assertion_id)` has already been seen and is unexpired.
    /// If fresh, records it until `not_on_or_after` (capped at `now + 24h`).
    pub fn check_and_record(
        &self,
        scope: &str,
        assertion_id: &str,
        not_on_or_after: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), XmlDsigError> {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let key = (scope.to_owned(), assertion_id.to_owned());
        if let Some(&existing_exp) = guard.get(&key)
            && existing_exp > now
        {
            return Err(XmlDsigError::ReplayedAssertionId(assertion_id.to_owned()));
        }

        // Prune expired entries whenever approaching capacity.
        if guard.len() >= self.max_entries {
            guard.retain(|_, exp| *exp > now);
        }

        // If still at capacity after pruning expired entries, evict the earliest-expiring entry.
        if guard.len() >= self.max_entries
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }

        let max_exp = now + ChronoDuration::hours(MAX_REPLAY_CACHE_TTL_HOURS);
        let stored_exp = not_on_or_after.min(max_exp);
        guard.insert(key, stored_exp);
        Ok(())
    }
}

// ============================================================================
// Test / Dev Signing Helpers (Real Self-Signed X.509 Certs + XML-DSig Signer)
// ============================================================================

#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::expect_used)]
pub mod test_support {
    use std::sync::OnceLock;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::EncodePublicKey as _;
    use rsa::PrivateKey as RsaPrivateKey;
    use rsa::pkcs1v15::{Signature as RsaSignature, SigningKey as RsaSigningKey};
    use rsa::signature::SignatureEncoding as _;
    use sha1::Sha1;
    use sha2::{Sha256, Sha384, Sha512};

    use super::{
        C14nAlgorithm, DS_NS, DigestAlgorithm, EC_NS, SignatureAlgorithm,
        TRANSFORM_ENVELOPED_SIGNATURE, XmlDocument, XmlElement, XmlNode, canonicalize_element,
        parse_xml,
    };

    enum TestKeyPair {
        Rsa(Box<RsaPrivateKey>),
        P256(P256SigningKey),
    }

    /// Real RSA-2048 or P-256 test IdP signer with a genuine self-signed X.509 v3 certificate.
    pub struct TestSamlSigner {
        key: TestKeyPair,
        cert_der: Vec<u8>,
        cert_pem: String,
        cert_b64: String,
    }

    static DEFAULT_RSA_SIGNER: OnceLock<TestSamlSigner> = OnceLock::new();

    /// Returns a process-cached RSA-2048 self-signed SAML test signer (avoids regenerating
    /// 2048-bit RSA keys on every integration test).
    #[must_use]
    pub fn default_rsa_signer() -> &'static TestSamlSigner {
        DEFAULT_RSA_SIGNER.get_or_init(TestSamlSigner::generate_rsa2048)
    }

    impl TestSamlSigner {
        /// Generates a fresh RSA-2048 keypair and genuine self-signed X.509 v3 DER/PEM certificate.
        #[must_use]
        pub fn generate_rsa2048() -> Self {
            let mut rng = rsa::rand_core::UnwrapErr(getrandom::SysRng);
            let priv_key =
                RsaPrivateKey::new(&mut rng, 2048).expect("RSA-2048 test key generation failed");
            let spki_doc = priv_key
                .to_public_key()
                .to_public_key_der()
                .expect("RSA SPKI encoding failed");
            // sha256WithRSAEncryption OID: 1.2.840.113549.1.1.11 + NULL
            let sig_alg_id = der_seq(&[
                der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]),
                der_null(),
            ]);
            let tbs = build_tbs_cert(&sig_alg_id, spki_doc.as_bytes());
            let sk = RsaSigningKey::<Sha256>::new(priv_key.clone());
            let sig: RsaSignature = rsa::signature::Signer::sign(&sk, &tbs);
            let cert_der = der_seq(&[tbs, sig_alg_id, der_bit_string(&sig.to_bytes())]);
            Self::from_parts(TestKeyPair::Rsa(Box::new(priv_key)), cert_der)
        }

        /// Generates a fresh P-256 keypair and genuine self-signed X.509 v3 DER/PEM certificate.
        #[must_use]
        pub fn generate_p256() -> Self {
            let sk = P256SigningKey::generate();
            let spki_doc = sk
                .verifying_key()
                .to_public_key_der()
                .expect("P-256 SPKI encoding failed");
            // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
            let sig_alg_id = der_seq(&[der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02])]);
            let tbs = build_tbs_cert(&sig_alg_id, spki_doc.as_bytes());
            let sig: P256Signature = sk.sign(&tbs);
            let sig_der = sig.to_der();
            let cert_der = der_seq(&[tbs, sig_alg_id, der_bit_string(sig_der.as_bytes())]);
            Self::from_parts(TestKeyPair::P256(sk), cert_der)
        }

        fn from_parts(key: TestKeyPair, cert_der: Vec<u8>) -> Self {
            let cert_b64 = STANDARD.encode(&cert_der);
            let cert_pem =
                format!("-----BEGIN CERTIFICATE-----\n{cert_b64}\n-----END CERTIFICATE-----\n");
            Self {
                key,
                cert_der,
                cert_pem,
                cert_b64,
            }
        }

        #[must_use]
        pub fn cert_der(&self) -> &[u8] {
            &self.cert_der
        }

        #[must_use]
        pub fn cert_pem(&self) -> &str {
            &self.cert_pem
        }

        #[must_use]
        pub fn cert_b64(&self) -> &str {
            &self.cert_b64
        }

        #[must_use]
        pub fn default_sig_alg(&self) -> SignatureAlgorithm {
            match self.key {
                TestKeyPair::Rsa(_) => SignatureAlgorithm::RsaSha256,
                TestKeyPair::P256(_) => SignatureAlgorithm::EcdsaSha256,
            }
        }

        /// Signs an XML document by inserting an enveloped `<ds:Signature>` directly inside
        /// the element with `ID="{target_id}"` using Exclusive C14N + SHA-256 by default.
        pub fn sign_enveloped_default(&self, xml: &str, target_id: &str) -> Result<String, String> {
            self.sign_enveloped(
                xml,
                target_id,
                self.default_sig_alg(),
                C14nAlgorithm::ExclusiveOmitComments,
                DigestAlgorithm::Sha256,
                &[],
                true,
            )
        }

        /// Signs an XML document with full control over signature, C14N, digest, inclusive prefixes,
        /// and whether to embed `<ds:X509Certificate>` inside `<ds:KeyInfo>`.
        #[allow(clippy::too_many_arguments)]
        pub fn sign_enveloped(
            &self,
            xml: &str,
            target_id: &str,
            sig_alg: SignatureAlgorithm,
            c14n_alg: C14nAlgorithm,
            digest_alg: DigestAlgorithm,
            inclusive_prefixes: &[&str],
            include_key_info: bool,
        ) -> Result<String, String> {
            let doc = parse_xml(xml).map_err(|e| format!("parse input XML failed: {e}"))?;
            let (target, ancestors) = find_element_by_id(&doc, target_id)
                .ok_or_else(|| format!("element with ID='{target_id}' not found"))?;

            let inc_set = inclusive_prefixes
                .iter()
                .map(|p| {
                    if *p == "#default" {
                        None
                    } else {
                        Some((*p).to_owned())
                    }
                })
                .collect();

            let target_c14n = canonicalize_element(target, &ancestors, c14n_alg, &inc_set, None);
            let digest_b64 = STANDARD.encode(digest_alg.compute(&target_c14n));

            let inc_ns_xml = if inclusive_prefixes.is_empty() {
                String::new()
            } else {
                let list = inclusive_prefixes.join(" ");
                format!(r#"<ec:InclusiveNamespaces xmlns:ec="{EC_NS}" PrefixList="{list}"/>"#)
            };

            let signed_info_xml = format!(
                concat!(
                    r##"<ds:SignedInfo xmlns:ds="{ds}">"##,
                    r##"<ds:CanonicalizationMethod Algorithm="{c14n}">{inc}</ds:CanonicalizationMethod>"##,
                    r##"<ds:SignatureMethod Algorithm="{sig_alg}"/>"##,
                    r##"<ds:Reference URI="#{target_id}">"##,
                    r##"<ds:Transforms>"##,
                    r##"<ds:Transform Algorithm="{env}"/>"##,
                    r##"<ds:Transform Algorithm="{c14n}">{inc}</ds:Transform>"##,
                    r##"</ds:Transforms>"##,
                    r##"<ds:DigestMethod Algorithm="{dig}"/>"##,
                    r##"<ds:DigestValue>{digest_b64}</ds:DigestValue>"##,
                    r##"</ds:Reference>"##,
                    r##"</ds:SignedInfo>"##
                ),
                ds = DS_NS,
                c14n = c14n_alg.uri(),
                inc = inc_ns_xml,
                sig_alg = sig_alg.uri(),
                target_id = target_id,
                env = TRANSFORM_ENVELOPED_SIGNATURE,
                dig = digest_alg.uri(),
                digest_b64 = digest_b64,
            );

            // Build the full XML with a placeholder SignatureValue, parse it to get exact
            // ancestor namespace context for <ds:SignedInfo>, then compute SignatureValue.
            let key_info_xml = if include_key_info {
                format!(
                    r#"<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"#,
                    self.cert_b64
                )
            } else {
                String::new()
            };
            let placeholder_sig = format!(
                r#"<ds:Signature xmlns:ds="{DS_NS}">{signed_info_xml}<ds:SignatureValue>__SIG_PLACEHOLDER__</ds:SignatureValue>{key_info_xml}</ds:Signature>"#
            );
            let with_placeholder = inject_child_after_open_tag(xml, target_id, &placeholder_sig)?;

            let doc2 = parse_xml(&with_placeholder)
                .map_err(|e| format!("parse XML with placeholder signature failed: {e}"))?;
            let (target2, ancestors2) = find_element_by_id(&doc2, target_id)
                .ok_or_else(|| format!("target '{target_id}' missing after injection"))?;
            let sig_el = target2
                .first_child_named(DS_NS, "Signature")
                .ok_or("injected <ds:Signature> not found")?;
            let si_el = sig_el
                .first_child_named(DS_NS, "SignedInfo")
                .ok_or("injected <ds:SignedInfo> not found")?;
            let mut si_ancestors = ancestors2;
            si_ancestors.push(target2);
            si_ancestors.push(sig_el);
            let si_c14n = canonicalize_element(si_el, &si_ancestors, c14n_alg, &inc_set, None);

            let sig_bytes = self.sign_raw(&si_c14n, sig_alg)?;
            let sig_b64 = STANDARD.encode(&sig_bytes);
            Ok(with_placeholder.replace("__SIG_PLACEHOLDER__", &sig_b64))
        }

        fn sign_raw(&self, data: &[u8], sig_alg: SignatureAlgorithm) -> Result<Vec<u8>, String> {
            match (&self.key, sig_alg) {
                (TestKeyPair::Rsa(priv_key), SignatureAlgorithm::RsaSha1) => {
                    let sk = RsaSigningKey::<Sha1>::new((**priv_key).clone());
                    let sig: RsaSignature = rsa::signature::Signer::sign(&sk, data);
                    Ok(sig.to_bytes().to_vec())
                }
                (TestKeyPair::Rsa(priv_key), SignatureAlgorithm::RsaSha256) => {
                    let sk = RsaSigningKey::<Sha256>::new((**priv_key).clone());
                    let sig: RsaSignature = rsa::signature::Signer::sign(&sk, data);
                    Ok(sig.to_bytes().to_vec())
                }
                (TestKeyPair::Rsa(priv_key), SignatureAlgorithm::RsaSha384) => {
                    let sk = RsaSigningKey::<Sha384>::new((**priv_key).clone());
                    let sig: RsaSignature = rsa::signature::Signer::sign(&sk, data);
                    Ok(sig.to_bytes().to_vec())
                }
                (TestKeyPair::Rsa(priv_key), SignatureAlgorithm::RsaSha512) => {
                    let sk = RsaSigningKey::<Sha512>::new((**priv_key).clone());
                    let sig: RsaSignature = rsa::signature::Signer::sign(&sk, data);
                    Ok(sig.to_bytes().to_vec())
                }
                (TestKeyPair::P256(sk), SignatureAlgorithm::EcdsaSha256) => {
                    let sig: P256Signature = sk.sign(data);
                    Ok(sig.to_bytes().to_vec())
                }
                _ => Err("key type does not match requested signature algorithm".into()),
            }
        }
    }

    fn find_element_by_id<'a>(
        doc: &'a XmlDocument,
        id: &str,
    ) -> Option<(&'a XmlElement, Vec<&'a XmlElement>)> {
        let mut path = Vec::new();
        find_el_rec(&doc.root, id, &mut path)
    }

    fn find_el_rec<'a>(
        el: &'a XmlElement,
        id: &str,
        ancestors: &mut Vec<&'a XmlElement>,
    ) -> Option<(&'a XmlElement, Vec<&'a XmlElement>)> {
        if el.attr("ID") == Some(id) {
            return Some((el, ancestors.clone()));
        }
        ancestors.push(el);
        for child in &el.children {
            if let XmlNode::Element(c) = child
                && let Some(found) = find_el_rec(c, id, ancestors)
            {
                return Some(found);
            }
        }
        ancestors.pop();
        None
    }

    fn inject_child_after_open_tag(
        xml: &str,
        target_id: &str,
        child_xml: &str,
    ) -> Result<String, String> {
        let needle_dq = format!(r#"ID="{target_id}""#);
        let needle_sq = format!(r#"ID='{target_id}'"#);
        let id_pos = xml
            .find(&needle_dq)
            .or_else(|| xml.find(&needle_sq))
            .ok_or_else(|| format!("could not locate ID='{target_id}' in XML text"))?;
        let gt_offset = xml[id_pos..]
            .find('>')
            .ok_or("could not find closing '>' of target element start tag")?;
        let insert_pos = id_pos + gt_offset + 1;
        let mut out = String::with_capacity(xml.len() + child_xml.len());
        out.push_str(&xml[..insert_pos]);
        out.push_str(child_xml);
        out.push_str(&xml[insert_pos..]);
        Ok(out)
    }

    // Minimal ASN.1 DER builders for genuine self-signed X.509 v3 test certificates.
    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(content.len() + 5);
        out.push(tag);
        let len = content.len();
        if len < 128 {
            out.push(u8::try_from(len).unwrap_or(0));
        } else if len < 256 {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap_or(0));
        } else {
            out.push(0x82);
            out.push(u8::try_from((len >> 8) & 0xFF).unwrap_or(0));
            out.push(u8::try_from(len & 0xFF).unwrap_or(0));
        }
        out.extend_from_slice(content);
        out
    }

    fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        der_tlv(0x31, &body)
    }

    fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
        der_tlv(0x06, oid_bytes)
    }

    fn der_null() -> Vec<u8> {
        vec![0x05, 0x00]
    }

    fn der_int(val: &[u8]) -> Vec<u8> {
        der_tlv(0x02, val)
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0x00); // 0 unused bits
        body.extend_from_slice(bytes);
        der_tlv(0x03, &body)
    }

    fn der_utf8_string(s: &str) -> Vec<u8> {
        der_tlv(0x0C, s.as_bytes())
    }

    fn der_utc_time(s: &str) -> Vec<u8> {
        der_tlv(0x17, s.as_bytes())
    }

    fn build_tbs_cert(sig_alg_id: &[u8], spki_der: &[u8]) -> Vec<u8> {
        let version = der_tlv(0xA0, &der_int(&[0x02])); // v3
        let serial = der_int(&[0x01]);
        // CN=rCIAM Test SAML IdP (OID 2.5.4.3 = 0x55 0x04 0x03)
        let cn = der_seq(&[
            der_oid(&[0x55, 0x04, 0x03]),
            der_utf8_string("rCIAM Test SAML IdP"),
        ]);
        let name = der_seq(&[der_set(&[cn])]);
        let validity = der_seq(&[der_utc_time("250101000000Z"), der_utc_time("350101000000Z")]);
        der_seq(&[
            version,
            serial,
            sig_alg_id.to_vec(),
            name.clone(),
            validity,
            name,
            spki_der.to_vec(),
        ])
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::test_support::{TestSamlSigner, default_rsa_signer};
    use super::*;

    fn sample_response_xml() -> String {
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_1" IssueInstant="2026-12-23T12:00:00Z" Destination="http://localhost:8080/t/dev/federation/saml/corp/acs"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_assert_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="2030-01-01T00:00:00Z"><saml:AudienceRestriction><saml:Audience>http://localhost:8080/t/dev</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>"#.to_owned()
    }

    #[test]
    fn rsa_sha256_sha384_sha512_sha1_enveloped_signatures_verify() {
        let signer = default_rsa_signer();
        let xml = sample_response_xml();

        for (sig_alg, dig_alg, c14n_alg) in [
            (
                SignatureAlgorithm::RsaSha256,
                DigestAlgorithm::Sha256,
                C14nAlgorithm::ExclusiveOmitComments,
            ),
            (
                SignatureAlgorithm::RsaSha384,
                DigestAlgorithm::Sha384,
                C14nAlgorithm::ExclusiveWithComments,
            ),
            (
                SignatureAlgorithm::RsaSha512,
                DigestAlgorithm::Sha512,
                C14nAlgorithm::InclusiveOmitComments,
            ),
            (
                SignatureAlgorithm::RsaSha1,
                DigestAlgorithm::Sha1,
                C14nAlgorithm::InclusiveWithComments,
            ),
        ] {
            let signed = signer
                .sign_enveloped(&xml, "_assert_1", sig_alg, c14n_alg, dig_alg, &[], true)
                .unwrap();
            let doc = parse_xml(&signed).unwrap();
            let verified = verify_saml_response(&doc, signer.cert_pem()).unwrap();
            assert!(!verified.response_signed);
            assert!(verified.assertion_signed);
            assert_eq!(verified.assertion.attr("ID"), Some("_assert_1"));
        }
    }

    #[test]
    fn p256_ecdsa_sha256_enveloped_signature_verifies_raw_and_without_keyinfo() {
        let signer = TestSamlSigner::generate_p256();
        let xml = sample_response_xml();

        let signed = signer
            .sign_enveloped(
                &xml,
                "_resp_1",
                SignatureAlgorithm::EcdsaSha256,
                C14nAlgorithm::ExclusiveOmitComments,
                DigestAlgorithm::Sha256,
                &["saml"],
                false,
            )
            .unwrap();
        let doc = parse_xml(&signed).unwrap();
        let verified = verify_saml_response(&doc, signer.cert_pem()).unwrap();
        assert!(verified.response_signed);
        assert!(!verified.assertion_signed);
    }

    #[test]
    fn rejects_dtd_xxe_duplicate_ids_and_duplicate_attrs() {
        let dtd = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1">&xxe;</samlp:Response>"#;
        assert!(matches!(parse_xml(dtd), Err(XmlDsigError::MalformedXml(_))));

        let dup_id = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_same"><saml:Assertion ID="_same"/></samlp:Response>"#;
        assert!(matches!(
            parse_xml(dup_id),
            Err(XmlDsigError::DuplicateId(_))
        ));

        let dup_attr = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" ID="_2"/>"#;
        assert!(matches!(
            parse_xml(dup_attr),
            Err(XmlDsigError::MalformedXml(_))
        ));
    }

    #[test]
    fn rejects_tampering_wrong_cert_unsigned_and_xsw_wrapped_assertion() {
        let signer = default_rsa_signer();
        let other = TestSamlSigner::generate_p256();
        let xml = sample_response_xml();

        // Unsigned
        let unsigned_doc = parse_xml(&xml).unwrap();
        assert!(matches!(
            verify_saml_response(&unsigned_doc, signer.cert_pem()),
            Err(XmlDsigError::MissingSignature(_))
        ));

        // Signed then tampered claim
        let signed = signer.sign_enveloped_default(&xml, "_assert_1").unwrap();
        let tampered = signed.replace("alice@example.com", "evil@example.com");
        let tampered_doc = parse_xml(&tampered).unwrap();
        assert!(matches!(
            verify_saml_response(&tampered_doc, signer.cert_pem()),
            Err(XmlDsigError::DigestMismatch)
        ));

        // Wrong trusted certificate
        let signed_doc = parse_xml(&signed).unwrap();
        assert!(matches!(
            verify_saml_response(&signed_doc, other.cert_pem()),
            Err(XmlDsigError::CertificateMismatch)
        ));

        // XSW: unsigned evil assertion prepended next to signed assertion
        let evil_assertion = r#"<saml:Assertion ID="_evil_1" Version="2.0" IssueInstant="2026-12-23T12:00:00Z"><saml:Subject><saml:NameID>evil@example.com</saml:NameID></saml:Subject></saml:Assertion>"#;
        let xsw = signed.replace(
            "<saml:Assertion ID=\"_assert_1\"",
            &format!("{evil_assertion}<saml:Assertion ID=\"_assert_1\""),
        );
        let xsw_doc = parse_xml(&xsw).unwrap();
        assert!(matches!(
            verify_saml_response(&xsw_doc, signer.cert_pem()),
            Err(XmlDsigError::InvalidStructure(_))
        ));
    }

    #[test]
    fn xml_comment_inside_name_id_does_not_truncate_subject() {
        let signer = default_rsa_signer();
        let xml = sample_response_xml();
        let signed = signer.sign_enveloped_default(&xml, "_assert_1").unwrap();
        // Injecting an XML comment into NameID is stripped by Exc-C14N without comments;
        // verify_saml_response must still produce the full canonical text "alice@example.com",
        // never truncated at the comment boundary (CVE-2018-0489 defense).
        let with_comment = signed.replace("alice@example.com", "alice<!--split-->@example.com");
        let doc = parse_xml(&with_comment).unwrap();
        let verified = verify_saml_response(&doc, signer.cert_pem()).unwrap();
        let name_id = verified
            .assertion
            .first_child_named(SAML_NS, "Subject")
            .and_then(|s| s.first_child_named(SAML_NS, "NameID"))
            .and_then(XmlElement::trimmed_text)
            .unwrap();
        assert_eq!(name_id, "alice@example.com");
    }

    #[test]
    fn ecdsa_sha256_accepts_asn1_der_signature_fallback() {
        let signer = TestSamlSigner::generate_p256();
        let xml = sample_response_xml();
        let signed = signer
            .sign_enveloped(
                &xml,
                "_assert_1",
                SignatureAlgorithm::EcdsaSha256,
                C14nAlgorithm::ExclusiveOmitComments,
                DigestAlgorithm::Sha256,
                &[],
                true,
            )
            .unwrap();
        // Convert the 64-byte raw P1363 <ds:SignatureValue> into ASN.1 DER and re-verify.
        let doc = parse_xml(&signed).unwrap();
        let assertion = doc.root.first_child_named(SAML_NS, "Assertion").unwrap();
        let sig_el = assertion.first_child_named(DS_NS, "Signature").unwrap();
        let raw_b64 = sig_el
            .first_child_named(DS_NS, "SignatureValue")
            .unwrap()
            .trimmed_text()
            .unwrap();
        let raw_bytes = STANDARD.decode(&raw_b64).unwrap();
        assert_eq!(raw_bytes.len(), 64);
        let p256_sig = P256Signature::from_slice(&raw_bytes).unwrap();
        let der_b64 = STANDARD.encode(p256_sig.to_der().as_bytes());
        let der_signed = signed.replace(&raw_b64, &der_b64);

        let der_doc = parse_xml(&der_signed).unwrap();
        verify_saml_response(&der_doc, signer.cert_pem()).unwrap();
    }

    #[test]
    fn replay_cache_rejects_duplicate_and_allows_after_expiry() {
        let cache = SamlAssertionReplayCache::with_capacity(4);
        let now = Utc::now();
        let exp = now + ChronoDuration::minutes(5);

        cache.check_and_record("idp1", "_a1", exp, now).unwrap();
        assert!(matches!(
            cache.check_and_record("idp1", "_a1", exp, now),
            Err(XmlDsigError::ReplayedAssertionId(_))
        ));
        // Different scope allowed
        cache.check_and_record("idp2", "_a1", exp, now).unwrap();
        // After expiry, same ID is no longer blocked
        cache
            .check_and_record(
                "idp1",
                "_a1",
                exp + ChronoDuration::minutes(10),
                exp + ChronoDuration::seconds(1),
            )
            .unwrap();
    }
}
