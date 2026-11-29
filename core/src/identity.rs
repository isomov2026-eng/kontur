use crate::{Result, fail};
use apple_codesign::cryptography::InMemoryPrivateKey;
use p12_keystore::{Pkcs12Archive, error::Error};
use x509_certificate::{CapturedX509Certificate, Sign};

pub fn read_pkcs12(
    data: &[u8],
    password: &str,
) -> Result<(CapturedX509Certificate, InMemoryPrivateKey)> {
    let archive = Pkcs12Archive::from_pkcs12(data, password).map_err(|error| match error {
        Error::MacError(_) => "Не прошла проверка .p12. Проверьте пароль и целостность файла.",
        Error::UnpadError | Error::Pkcs5Error(_) => {
            "Не удалось расшифровать .p12. Проверьте пароль и способ экспорта файла."
        }
        Error::UnsupportedEncryptionScheme | Error::UnsupportedMacAlgorithm => {
            "Этот способ защиты .p12 пока не поддерживается. Экспортируйте сертификат заново."
        }
        _ => "Не удалось прочитать .p12. Выберите исправный файл PKCS#12.",
    })?;

    let key = match archive.keys.as_slice() {
        [] => return fail("В .p12 нет закрытого ключа."),
        [bag] => InMemoryPrivateKey::from_pkcs8_der(bag.key.as_der())
            .map_err(|_| "Этот тип закрытого ключа .p12 пока не поддерживается.")?,
        _ => {
            return fail(
                "В .p12 несколько закрытых ключей. Выберите файл с одним сертификатом для подписи.",
            );
        }
    };
    let public_key = key.public_key_data();
    let mut identity = None;
    for bag in archive.certs {
        let candidate = CapturedX509Certificate::from_der(bag.cert.as_der())?;
        if candidate.public_key_data() != public_key {
            continue;
        }
        if identity.as_ref().is_some_and(|cert| cert != &candidate) {
            return fail(
                "В .p12 несколько сертификатов для выбранного ключа. Экспортируйте один сертификат.",
            );
        }
        identity = Some(candidate);
    }

    let identity = identity.ok_or("В .p12 нет сертификата, соответствующего закрытому ключу.")?;
    Ok((identity, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p12_keystore::{
        Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm, PrivateKey,
        PrivateKeyChain,
    };
    use x509_certificate::{EcdsaCurve, KeyAlgorithm, X509CertificateBuilder};
    use zeroize::Zeroizing;

    #[test]
    fn reads_modern_and_legacy_pkcs12_and_rejects_wrong_password() -> Result<()> {
        let (certificate, key) = X509CertificateBuilder::default()
            .create_with_random_keypair(KeyAlgorithm::Ecdsa(EcdsaCurve::Secp256r1))?;
        let (unrelated, _) = X509CertificateBuilder::default()
            .create_with_random_keypair(KeyAlgorithm::Ecdsa(EcdsaCurve::Secp256r1))?;
        let mut store = KeyStore::new();
        let der = key
            .private_key_data()
            .ok_or("generated key should be exportable")?;
        let chain = PrivateKeyChain::new(
            "fixture-key",
            PrivateKey::from_der(der.as_slice())?,
            [
                Certificate::from_der(certificate.constructed_data())?,
                Certificate::from_der(unrelated.constructed_data())?,
            ],
        );
        store.add_entry("fixture", KeyStoreEntry::PrivateKeyChain(chain));

        for (password, encryption, mac) in [
            (
                "test-Данные",
                EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
                MacAlgorithm::HmacSha256,
            ),
            (
                "",
                EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
                MacAlgorithm::HmacSha1,
            ),
        ] {
            let contents = Zeroizing::new(
                store
                    .writer(password)
                    .encryption_algorithm(encryption)
                    .encryption_iterations(2048)
                    .mac_algorithm(mac)
                    .mac_iterations(2048)
                    .write()?,
            );
            let (loaded_cert, loaded_key) = read_pkcs12(&contents, password)?;
            assert!(loaded_cert == certificate);
            assert_eq!(loaded_cert.public_key_data(), loaded_key.public_key_data());
            let Err(failure) = read_pkcs12(&contents, "wrong password") else {
                panic!("MAC must fail");
            };
            assert!(failure.to_string().contains("Не прошла проверка .p12"));
        }
        Ok(())
    }
}
