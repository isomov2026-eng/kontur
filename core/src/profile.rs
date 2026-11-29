use crate::{Result, fail, read_limited};
use apple_codesign::KnownCertificate;
use cryptographic_message_syntax::SignedData;
use plist::{Dictionary, Value};
use std::{io::Cursor, path::Path, time::SystemTime};
use x509_certificate::CapturedX509Certificate;

const APP_ID: &str = "application-identifier";
const TEAM: &str = "com.apple.developer.team-identifier";
const KEYCHAIN: &str = "keychain-access-groups";
const DEBUG: &str = "get-task-allow";
const PROFILE_SIGNER: &str = "Apple iPhone OS Provisioning Profile Signing";
const PROFILE_ISSUER: &str = "Apple iPhone Certification Authority";

pub struct Profile {
    pub data: Vec<u8>,
    pub app_pattern: String,
    prefix: String,
    team: String,
    allowed: Dictionary,
}

pub fn string<'a>(dict: &'a Dictionary, key: &str) -> Result<&'a str> {
    dict.get(key)
        .and_then(Value::as_string)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("Отсутствует строка {key}.").into())
}

fn list<'a>(dict: &'a Dictionary, key: &str) -> Result<&'a [Value]> {
    dict.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .filter(|values| !values.is_empty())
        .ok_or_else(|| format!("Отсутствует список {key} в профиле.").into())
}

pub fn dictionary(value: Value) -> Result<Dictionary> {
    value
        .into_dictionary()
        .ok_or_else(|| "Ожидался словарь plist.".into())
}

fn matches_pattern(value: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        !prefix.contains('*')
            && value
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty())
    } else {
        value == pattern
    }
}

fn permits(wanted: &Value, allowed: &Value) -> bool {
    match (wanted, allowed) {
        (Value::String(value), Value::String(pattern)) => matches_pattern(value, pattern),
        (Value::Boolean(false), Value::Boolean(_)) => true,
        (Value::Array(values), Value::Array(allowed)) => values
            .iter()
            .all(|value| allowed.iter().any(|candidate| permits(value, candidate))),
        (Value::Dictionary(values), Value::Dictionary(allowed)) => {
            values.iter().all(|(key, value)| {
                allowed
                    .get(key)
                    .is_some_and(|candidate| permits(value, candidate))
            })
        }
        _ => wanted == allowed,
    }
}

fn has_profile_signing_chain<'a>(
    leaf: &CapturedX509Certificate,
    mut intermediates: impl Iterator<Item = &'a CapturedX509Certificate>,
    roots: &[&CapturedX509Certificate],
) -> bool {
    leaf.subject_common_name().as_deref() == Some(PROFILE_SIGNER)
        && leaf.issuer_common_name().as_deref() == Some(PROFILE_ISSUER)
        && intermediates.any(|issuer| {
            leaf.issuer_name() == issuer.subject_name()
                && leaf.verify_signed_by_certificate(issuer).is_ok()
                && roots.iter().any(|root| {
                    // A trust anchor terminates the path, even if another root shares its key.
                    issuer.issuer_name() == root.subject_name()
                        && issuer.verify_signed_by_certificate(*root).is_ok()
                })
        })
}

fn verified_content(cms: &SignedData) -> Result<&[u8]> {
    let content = cms.signed_content().ok_or("Профиль Apple пуст.")?;
    let mut trusted_signer_found = false;
    for leaf in cms.certificates() {
        if !has_profile_signing_chain(leaf, cms.certificates(), KnownCertificate::all_roots()) {
            continue;
        }
        for signer in cms.signers() {
            let Ok(verifier) = signer.signature_verifier(std::iter::once(leaf)) else {
                continue;
            };
            trusted_signer_found = true;
            if verifier
                .verify(
                    &signer.signed_content_with_signed_data(cms),
                    signer.signature(),
                )
                .is_ok()
                && signer.verify_message_digest_with_signed_data(cms).is_ok()
            {
                return Ok(content);
            }
        }
    }
    if trusted_signer_found {
        fail(
            "Подпись профиля не соответствует его содержимому. Загрузите исходный профиль Apple заново.",
        )
    } else {
        fail("Не найдена доверенная цепочка сертификатов подписи профиля Apple.")
    }
}

impl Profile {
    #[cfg(test)]
    pub fn fixture(bundle: &str, label: &str) -> Self {
        Self {
            data: label.as_bytes().to_vec(),
            app_pattern: bundle.to_owned(),
            prefix: "TESTTEAM00".to_owned(),
            team: "TESTTEAM00".to_owned(),
            allowed: Dictionary::from_iter([
                (APP_ID, Value::String(format!("TESTTEAM00.{bundle}"))),
                (TEAM, Value::String("TESTTEAM00".to_owned())),
            ]),
        }
    }

    pub fn load(path: &Path, identity: &CapturedX509Certificate, team: &str) -> Result<Self> {
        let data = read_limited(path, 4 * 1024 * 1024)?;
        let cms = SignedData::parse_ber(&data)
            .map_err(|_| "Не удалось прочитать профиль .mobileprovision.")?;
        let record = dictionary(Value::from_reader(Cursor::new(verified_content(&cms)?))?)?;
        let expires = record
            .get("ExpirationDate")
            .and_then(Value::as_date)
            .ok_or("У профиля отсутствует срок действия.")?;
        if SystemTime::from(expires) <= SystemTime::now() {
            return fail("Срок действия профиля истёк. Выберите новый профиль Apple.");
        }
        if !list(&record, "Platform")?
            .iter()
            .any(|value| value.as_string() == Some("iOS"))
        {
            return fail("Профиль должен быть предназначен для iOS.");
        }
        if !record
            .get("ProvisionedDevices")
            .and_then(Value::as_array)
            .is_some_and(|devices| devices.iter().any(|value| value.as_string().is_some()))
        {
            return fail("Нужен профиль Development или Ad Hoc со списком устройств.");
        }
        if !list(&record, "TeamIdentifier")?
            .iter()
            .any(|value| value.as_string() == Some(team))
            || !list(&record, "DeveloperCertificates")?
                .iter()
                .any(|value| value.as_data() == Some(identity.constructed_data()))
        {
            return fail("Сертификат .p12 не входит в профиль Apple.");
        }
        let allowed = record
            .get("Entitlements")
            .and_then(Value::as_dictionary)
            .ok_or("В профиле отсутствует список разрешений.")?
            .clone();
        if string(&allowed, TEAM)? != team {
            return fail("Team ID сертификата и профиля различаются.");
        }
        let (prefix, app_pattern) = string(&allowed, APP_ID)?
            .split_once('.')
            .ok_or("Некорректный App ID в профиле.")?;
        if !list(&record, "ApplicationIdentifierPrefix")?
            .iter()
            .any(|value| value.as_string() == Some(prefix))
        {
            return fail("Префикс App ID отсутствует в профиле.");
        }
        Ok(Self {
            data,
            app_pattern: app_pattern.to_owned(),
            prefix: prefix.to_owned(),
            team: team.to_owned(),
            allowed,
        })
    }

    pub fn specificity(&self, bundle_id: &str) -> Option<usize> {
        matches_pattern(bundle_id, &self.app_pattern).then(|| {
            if self.app_pattern == bundle_id {
                usize::MAX
            } else {
                self.app_pattern.len()
            }
        })
    }

    pub fn entitlements(&self, bundle_id: &str, mut wanted: Dictionary) -> Result<String> {
        let app_id = format!("{}.{bundle_id}", self.prefix);
        let old_app_id = wanted
            .get(APP_ID)
            .and_then(Value::as_string)
            .map(str::to_owned);
        wanted.insert(APP_ID.into(), Value::String(app_id.clone()));
        wanted.insert(TEAM.into(), Value::String(self.team.clone()));
        wanted.insert(
            DEBUG.into(),
            Value::Boolean(
                self.allowed
                    .get(DEBUG)
                    .and_then(Value::as_boolean)
                    .unwrap_or(false),
            ),
        );
        if let Some(Value::Array(groups)) = wanted.get_mut(KEYCHAIN) {
            for group in groups {
                if group
                    .as_string()
                    .is_some_and(|value| Some(value) == old_app_id.as_deref())
                {
                    *group = Value::String(app_id.clone());
                }
            }
        } else if !wanted.contains_key(KEYCHAIN) {
            let default_group = Value::Array(vec![Value::String(app_id)]);
            if self
                .allowed
                .get(KEYCHAIN)
                .is_some_and(|value| permits(&default_group, value))
            {
                wanted.insert(KEYCHAIN.into(), default_group);
            }
        }
        for (key, value) in &wanted {
            if key == DEBUG && value.as_boolean() == Some(false) {
                continue;
            }
            if !self
                .allowed
                .get(key)
                .is_some_and(|allowed| permits(value, allowed))
            {
                return fail(format!("Профиль для {bundle_id} не разрешает {key}."));
            }
        }
        let mut xml = Vec::new();
        Value::Dictionary(wanted).to_writer_xml(&mut xml)?;
        Ok(String::from_utf8(xml)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_certificate::{
        EcdsaCurve, InMemorySigningKeyPair, KeyAlgorithm, X509CertificateBuilder,
    };

    #[test]
    fn profile_chain_terminates_at_the_matching_trust_anchor() -> Result<()> {
        let key =
            InMemorySigningKeyPair::generate_random(KeyAlgorithm::Ecdsa(EcdsaCurve::Secp256r1))?;
        let certificate = |name: &str, issuer: &str| -> Result<CapturedX509Certificate> {
            let mut builder = X509CertificateBuilder::default();
            builder
                .subject()
                .append_common_name_utf8_string(name)
                .map_err(|_| "invalid fixture subject")?;
            builder
                .issuer()
                .append_common_name_utf8_string(issuer)
                .map_err(|_| "invalid fixture issuer")?;
            Ok(builder.create_with_key_pair(&key)?)
        };
        let root = certificate("Test Root", "Test Root")?;
        let same_key_root = certificate("Other Root", "Other Root")?;
        let intermediate = certificate(PROFILE_ISSUER, "Test Root")?;
        let leaf = certificate(PROFILE_SIGNER, PROFILE_ISSUER)?;

        let greedy = leaf.resolve_signing_chain([&intermediate, &root, &same_key_root].into_iter());
        assert_eq!(greedy.len(), 3);
        assert!(has_profile_signing_chain(
            &leaf,
            [&intermediate].into_iter(),
            &[&same_key_root, &root]
        ));
        assert!(!has_profile_signing_chain(
            &leaf,
            [&intermediate].into_iter(),
            &[&same_key_root]
        ));
        assert!(!has_profile_signing_chain(
            &leaf,
            [&intermediate].into_iter(),
            KnownCertificate::all_roots()
        ));
        Ok(())
    }

    #[test]
    fn preserves_capabilities_only_when_allowed() -> Result<()> {
        let allowed = Dictionary::from_iter([
            (APP_ID, Value::String("TEAM.com.example.*".into())),
            (TEAM, Value::String("TEAM".into())),
            (KEYCHAIN, Value::Array(vec![Value::String("TEAM.*".into())])),
            ("aps-environment", Value::String("production".into())),
        ]);
        let profile = Profile {
            data: vec![],
            app_pattern: "com.example.*".into(),
            prefix: "TEAM".into(),
            team: "TEAM".into(),
            allowed,
        };
        let bundle = "com.example.app";
        let mut old = Dictionary::from_iter([
            (APP_ID, Value::String("OLD.com.example.app".into())),
            (
                KEYCHAIN,
                Value::Array(vec![Value::String("OLD.com.example.app".into())]),
            ),
        ]);
        let xml = profile.entitlements(bundle, old.clone())?;
        let signed = dictionary(Value::from_reader(Cursor::new(xml))?)?;
        assert_eq!(string(&signed, APP_ID)?, "TEAM.com.example.app");
        assert_eq!(
            signed[KEYCHAIN].as_array().unwrap()[0].as_string(),
            Some("TEAM.com.example.app")
        );
        assert!(!signed.contains_key("aps-environment"));
        old.insert(
            "aps-environment".into(),
            Value::String("development".into()),
        );
        assert!(profile.entitlements(bundle, old).is_err());
        assert!(profile.specificity("com.examples.app").is_none());
        Ok(())
    }
}
