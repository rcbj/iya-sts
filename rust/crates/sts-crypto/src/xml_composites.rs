// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE COMPOSITES AN XML SURFACE ENABLES (#2696): `signature_policy.ts`'s
//! `XML_SURFACES`, `xmlComposites()` and `xmlCompositeCause()`, and
//! `algorithm_registry.js`'s `PROVISIONAL_XML`.
//!
//! WS-Trust, SAML 2.0, SAML 1.1 and WS-Federation sign, verify, encrypt and
//! decrypt through the same functions of this crate, and a composite is
//! enabled PER SURFACE: only where `<surface>.xmlComposites` lists it is it
//! signed with, accepted, encrypted to or decrypted from. Its XML identifier
//! is this service's own until a standard names one, so nothing uses it by
//! default.
//!
//! **THE SURFACE IS AN ARGUMENT HERE AND AMBIENT IN NODE.** This crate reads
//! no request, so the family that asks says which surface it is on, and
//! `Default` is no surface, on which no composite is enabled — what Node
//! answers for the console, a scheduler job or a federation relationship. A
//! SAML assertion signed for a WS-Trust answer therefore passes WS-Trust's.

use sts_core::errors::codes;
use sts_core::settings::Settings;

use crate::xmldsig::Cause;

/// `PROVISIONAL_XML`: each composite and its identifier.
pub const PROVISIONAL_XML: [(&str, &str); 5] = [
    (
        "ML-DSA-65-ES384",
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65-es384",
    ),
    (
        "ML-DSA-87-ES384",
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87-es384",
    ),
    (
        "ml-kem-768-x25519",
        "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768-x25519",
    ),
    (
        "ml-kem-768-p256",
        "http://www.w3.org/2026/08/xmldsig-more#ml-kem-768-p256",
    ),
    (
        "ml-kem-1024-p384",
        "http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024-p384",
    ),
];

/// A surface that is configured on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmlSurface {
    WsTrust,
    Saml2,
    Saml11,
    WsFed,
}

// No spans below: constants, and an answer asked for every composite made or
// read, a hot path in Node too.
impl XmlSurface {
    /// The settings group (`wstrust`).
    pub const fn id(self) -> &'static str {
        match self {
            XmlSurface::WsTrust => "wstrust",
            XmlSurface::Saml2 => "saml2",
            XmlSurface::Saml11 => "saml11",
            XmlSurface::WsFed => "wsfed",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            XmlSurface::WsTrust => "WS-Trust",
            XmlSurface::Saml2 => "SAML 2.0",
            XmlSurface::Saml11 => "SAML 1.1",
            XmlSurface::WsFed => "WS-Federation",
        }
    }

    /// The setting that lists its composites.
    pub const fn setting(self) -> &'static str {
        match self {
            XmlSurface::WsTrust => "wstrust.xmlComposites",
            XmlSurface::Saml2 => "saml2.xmlComposites",
            XmlSurface::Saml11 => "saml11.xmlComposites",
            XmlSurface::WsFed => "wsfed.xmlComposites",
        }
    }
}

/// The surface a call is on, and what it enables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct XmlComposites {
    surface: Option<XmlSurface>,
    enabled: Vec<String>,
}

impl XmlComposites {
    /// A surface and its list; a name with no identifier is dropped.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(surface: XmlSurface, listed: &[String]) -> XmlComposites {
        XmlComposites {
            surface: Some(surface),
            enabled: listed
                .iter()
                .map(|one| one.trim())
                .filter(|one| PROVISIONAL_XML.iter().any(|(n, _)| n == one))
                .map(str::to_string)
                .collect(),
        }
    }

    /// `xmlComposites(surface)`, as the ambient realm holds the setting,
    /// which is one string where it came from the environment.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn from_settings(
        settings: &Settings,
        surface: XmlSurface,
    ) -> XmlComposites {
        let value = settings.value_of(surface.setting());
        if value.as_list().is_empty() {
            let listed: Vec<String> =
                value.as_str().split(',').map(str::to_string).collect();
            return XmlComposites::new(surface, &listed);
        }
        XmlComposites::new(surface, value.as_list())
    }

    /// The names enabled, none outside every surface.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn enabled(&self) -> &[String] {
        &self.enabled
    }

    /// `xmlCompositeCause()`: why a composite may not be used here, or
    /// `None` where the surface lists it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn cause(&self, name: &str) -> Option<Cause> {
        let Some(surface) = self.surface else {
            return Some(Cause {
                code: codes::STS_KEYS_0296,
                message: format!(
                    "{} is a composite whose XML identifier is provisional, \
                     and it is enabled per XML surface (wstrust, saml2, \
                     saml11 or wsfed .xmlComposites); this is none of them.",
                    name
                ),
            });
        };
        if self.enabled.iter().any(|one| one == name) {
            return None;
        }
        Some(Cause {
            code: codes::STS_KEYS_0296,
            message: format!(
                "{} is a composite whose XML identifier is provisional, and \
                 {} does not use it: {} does not list it.",
                name,
                surface.label(),
                surface.setting()
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_composite_is_enabled_only_where_its_surface_lists_it() {
        let listed =
            vec![" ml-kem-768-p256".to_string(), "ml-kem-768".to_string()];
        let on = XmlComposites::new(XmlSurface::WsTrust, &listed);
        assert_eq!(on.enabled(), ["ml-kem-768-p256"]);
        assert_eq!(on.cause("ml-kem-768-p256"), None);
        let why = on.cause("ML-DSA-65-ES384").unwrap().message;
        assert!(why.contains("WS-Trust does not use it"), "{}", why);
        let none = XmlComposites::default();
        let why = none.cause("ml-kem-768-p256").unwrap().message;
        assert!(why.contains("this is none of them"), "{}", why);
    }
}
