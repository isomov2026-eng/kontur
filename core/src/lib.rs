mod archive;
mod profile;
#[cfg(test)]
mod signing_test;

use apple_codesign::{
    AppleCertificate, Blob, CodeSignatureFlags, CodeSigningCertificateExtension, MachFile,
    SettingsScope, SigningSettings, UnifiedSigner, cryptography::parse_pfx_data,
};
use goblin::mach::{
    cputype::CPU_TYPE_ARM64,
    header::{MH_DYLIB, MH_EXECUTE},
    load_command::{CommandVariant, PLATFORM_IOS},
};
use plist::{Dictionary, Value};
use profile::{Profile, dictionary, string};
use std::{
    collections::{HashMap, HashSet},
    error::Error,
    ffi::{CStr, CString, c_char},
    fs::{self, File},
    io::{Cursor, Read},
    panic::catch_unwind,
    path::{Path, PathBuf},
    time::SystemTime,
};
use walkdir::WalkDir;
use x509_certificate::{CapturedX509Certificate, Sign};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_BINARY: u64 = 128 * 1024 * 1024;

fn fail<T>(message: impl Into<Box<dyn Error>>) -> Result<T> {
    Err(message.into())
}

fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return fail(format!(
            "Файл {} слишком большой.",
            path.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    Ok(bytes)
}

fn read_entitlements(slice: &apple_codesign::MachOBinary<'_>) -> Result<Dictionary> {
    let Some(signature) = slice.code_signature()? else {
        return Ok(Dictionary::new());
    };
    let xml = signature
        .entitlements()?
        .map(|value| Value::from_reader_xml(Cursor::new(value.as_str().as_bytes())))
        .transpose()?;
    let der = match signature.entitlements_der()? {
        Some(value) => Some(value.parse_der()?),
        None => None,
    };
    if let (Some(xml), Some(der)) = (&xml, &der)
        && xml != der
    {
        return fail("XML и DER разрешения исходного приложения различаются.");
    }
    xml.or(der)
        .map(dictionary)
        .unwrap_or_else(|| Ok(Dictionary::new()))
}

fn is_macho(path: &Path) -> Result<bool> {
    let mut magic = [0; 4];
    match File::open(path)?.read_exact(&mut magic) {
        Ok(()) => Ok(matches!(
            u32::from_be_bytes(magic),
            0xfeedface
                | 0xfeedfacf
                | 0xcefaedfe
                | 0xcffaedfe
                | 0xcafebabe
                | 0xbebafeca
                | 0xcafebabf
                | 0xbfbafeca
        ) && path.extension().is_none_or(|ext| ext != "class")),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn inspect_macho(data: &[u8], provisioned: bool) -> Result<Dictionary> {
    let mach = MachFile::parse(data)?;
    let mut entitlements = None;
    for slice in mach.iter_macho() {
        let mut ios = false;
        for command in &slice.macho.load_commands {
            match command.command {
                CommandVariant::EncryptionInfo32(info) if info.cryptid != 0 => {
                    return fail(
                        "IPA содержит зашифрованный исполняемый файл. Нужен IPA из сборки разработчика.",
                    );
                }
                CommandVariant::EncryptionInfo64(info) if info.cryptid != 0 => {
                    return fail(
                        "IPA содержит зашифрованный исполняемый файл. Нужен IPA из сборки разработчика.",
                    );
                }
                CommandVariant::BuildVersion(version) if version.platform == PLATFORM_IOS => {
                    ios = true
                }
                CommandVariant::VersionMinIphoneos(_) => ios = true,
                _ => {}
            }
        }
        let expected = if provisioned { MH_EXECUTE } else { MH_DYLIB };
        if !ios
            || slice.macho.header.cputype != CPU_TYPE_ARM64
            || slice.macho.header.filetype != expected
        {
            return fail(
                "Нужна сборка ARM64 для iPhone. Проверьте, что IPA предназначен для физического устройства.",
            );
        }
        let current = read_entitlements(slice)?;
        if entitlements
            .as_ref()
            .is_some_and(|previous| previous != &current)
        {
            return fail("Архитектуры одного исполняемого файла имеют разные разрешения.");
        }
        entitlements = Some(current);
    }
    let entitlements = entitlements.ok_or("В исполняемом файле нет кода Mach-O.")?;
    if !provisioned && !entitlements.is_empty() {
        return fail("Встроенная библиотека содержит собственные разрешения.");
    }
    Ok(entitlements)
}

fn relative_scope(path: &Path) -> Result<SettingsScope> {
    if path.as_os_str().is_empty() {
        return Ok(SettingsScope::Main);
    }
    Ok(SettingsScope::Path(
        path.to_str().ok_or("Путь не в UTF-8.")?.to_owned(),
    ))
}

fn configure_scope(settings: &mut SigningSettings<'_>, scope: SettingsScope) {
    settings.set_code_signature_flags(scope.clone(), CodeSignatureFlags::empty());
    settings.set_auto_designated_requirement(scope);
}

fn select_profile<'a>(profiles: &'a [Profile], bundle: &str) -> Result<&'a Profile> {
    let best = profiles
        .iter()
        .filter_map(|profile| profile.specificity(bundle))
        .max()
        .ok_or_else(|| format!("Добавьте профиль Apple для {bundle}."))?;
    let mut candidates = profiles
        .iter()
        .filter(|profile| profile.specificity(bundle) == Some(best));
    let first = candidates.next().expect("maximum exists");
    if candidates.any(|candidate| candidate.data != first.data) {
        return fail(format!(
            "Для {bundle} подходит несколько профилей. Оставьте один."
        ));
    }
    Ok(first)
}

struct CodeFiles {
    provisioned: HashMap<PathBuf, Dictionary>,
    binaries: HashSet<PathBuf>,
}

fn prepare_bundle(
    app: &Path,
    profiles: &[Profile],
    settings: &mut SigningSettings<'_>,
) -> Result<CodeFiles> {
    let mut code = CodeFiles {
        provisioned: HashMap::new(),
        binaries: HashSet::new(),
    };
    let mut bundle_ids = HashSet::new();
    let bundles = WalkDir::new(app)
        .into_iter()
        .filter_entry(|entry| {
            entry.file_name() != "_CodeSignature" && entry.file_name() != "SC_Info"
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for entry in &bundles {
        let bundle = entry.path();
        if !entry.file_type().is_dir() {
            continue;
        }
        let ext = bundle.extension().and_then(|value| value.to_str());
        if !matches!(ext, Some("app" | "appex")) {
            continue;
        }
        if bundle != app && ext == Some("app") {
            return fail("Вложенные пакеты .app, App Clips и приложения Watch не поддерживаются.");
        }
        let info_path = bundle.join("Info.plist");
        let info = dictionary(Value::from_reader(Cursor::new(read_limited(
            &info_path,
            4 * 1024 * 1024,
        )?))?)?;
        let bundle_id = string(&info, "CFBundleIdentifier")?;
        if !bundle_id.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }) || !bundle_ids.insert(bundle_id.to_owned())
        {
            return fail("В IPA найден некорректный или повторяющийся Bundle ID.");
        }
        let name = string(&info, "CFBundleExecutable")?;
        if name == "." || name == ".." || name.contains(['/', '\\', ':']) {
            return fail("Некорректное имя исполняемого файла в Info.plist.");
        }
        let executable = bundle.join(name);
        let original = inspect_macho(&read_limited(&executable, MAX_BINARY)?, true)?;
        let profile = select_profile(profiles, bundle_id)?;
        let entitlements = profile.entitlements(bundle_id, original)?;
        let scope = relative_scope(bundle.strip_prefix(app)?)?;
        settings.set_entitlements_xml(scope.clone(), &entitlements)?;
        configure_scope(settings, scope);
        fs::write(bundle.join("embedded.mobileprovision"), &profile.data)?;
        code.provisioned.insert(
            executable.strip_prefix(app)?.to_owned(),
            dictionary(Value::from_reader_xml(Cursor::new(entitlements))?)?,
        );
    }
    for entry in bundles {
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry.path().strip_prefix(app)?;
        if code.provisioned.contains_key(relative) {
            code.binaries.insert(relative.to_owned());
        } else if is_macho(entry.path())? {
            inspect_macho(&read_limited(entry.path(), MAX_BINARY)?, false)?;
            configure_scope(settings, relative_scope(relative)?);
            code.binaries.insert(relative.to_owned());
        }
    }
    Ok(code)
}

fn verify_output(app: &Path, identity: &CapturedX509Certificate, code: &CodeFiles) -> Result<()> {
    for path in &code.binaries {
        let data = read_limited(&app.join(path), MAX_BINARY + 4 * 1024 * 1024)?;
        for slice in MachFile::parse(&data)?.iter_macho() {
            let signature = slice
                .code_signature()?
                .ok_or("Исполняемый файл остался без подписи.")?;
            let directory = signature
                .code_directory()?
                .ok_or("В подписи отсутствует CodeDirectory.")?;
            let cms = signature
                .signed_data()?
                .ok_or("В подписи отсутствует CMS.")?;
            let signed_bytes = directory.to_blob_bytes()?;
            if !cms.signers().any(|signer| {
                signer
                    .signature_verifier(std::iter::once(identity))
                    .is_ok_and(|verifier| {
                        verifier
                            .verify(
                                &signer.signed_content_with_signed_data(&cms),
                                signer.signature(),
                            )
                            .is_ok()
                    })
                    && signer
                        .verify_message_digest_with_content(&signed_bytes)
                        .is_ok()
            }) {
                return fail(format!(
                    "Не прошла проверка подписи для {}.",
                    path.display()
                ));
            }
            for (_, directory) in signature.all_code_directories()? {
                let actual =
                    slice.code_digests(directory.digest_type, directory.page_size as usize)?;
                if !actual.iter().map(Vec::as_slice).eq(directory
                    .code_digests
                    .iter()
                    .map(|digest| digest.data.as_ref()))
                {
                    return fail(format!(
                        "Хеши исполняемого файла {} не совпадают.",
                        path.display()
                    ));
                }
            }
            if let Some(wanted) = code.provisioned.get(path)
                && &read_entitlements(slice)? != wanted
            {
                return fail(format!(
                    "Не удалось применить разрешения для {}.",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn sign_ipa(
    ipa: &Path,
    identity_path: &Path,
    profile_paths: &[PathBuf],
    password: &str,
    output: &Path,
) -> Result<()> {
    if profile_paths.is_empty() || profile_paths.len() > 32 {
        return fail("Выберите от 1 до 32 профилей Apple.");
    }
    let secret = Zeroizing::new(read_limited(identity_path, 4 * 1024 * 1024)?);
    let (identity, key) = parse_pfx_data(&secret, password).map_err(|error| match error {
        apple_codesign::AppleCodesignError::PfxBadPassword => "Неверный пароль сертификата .p12.",
        _ => "Не удалось открыть .p12. Экспортируйте один сертификат с закрытым ключом из «Связки ключей».",
    })?;
    if identity.public_key_data() != key.public_key_data() {
        return fail("Закрытый ключ не соответствует сертификату .p12.");
    }
    let now = SystemTime::now();
    if now < SystemTime::from(identity.validity_not_before())
        || now >= SystemTime::from(identity.validity_not_after())
    {
        return fail("Сертификат Apple ещё не действует или его срок действия истёк.");
    }
    use CodeSigningCertificateExtension::*;
    if !identity
        .apple_code_signing_extensions()
        .iter()
        .any(|extension| {
            matches!(
                extension,
                IPhoneDeveloper | AppleDeveloperCertificateSubmission
            )
        })
    {
        return fail("Нужен сертификат Apple Development или Apple Distribution для iOS.");
    }
    let team = identity
        .apple_team_id()
        .ok_or("У сертификата отсутствует Team ID.")?;
    let mut settings = SigningSettings::default();
    settings.set_signing_key(&key, identity.clone());
    if settings.chain_apple_certificates().is_none() {
        return fail("Не удалось построить цепочку доверия для сертификата Apple.");
    }
    settings.set_team_id(&team);
    let profiles = profile_paths
        .iter()
        .map(|path| {
            Profile::load(path, &identity, &team).map_err(|error| {
                format!(
                    "{} — {error}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                )
            })
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;

    sign_with_profiles(ipa, output, &identity, &profiles, settings)
}

fn sign_with_profiles(
    ipa: &Path,
    output: &Path,
    identity: &CapturedX509Certificate,
    profiles: &[Profile],
    mut settings: SigningSettings<'_>,
) -> Result<()> {
    let staging = tempfile::tempdir()?;
    let app = archive::unpack(ipa, staging.path())?;
    let code = prepare_bundle(&app, profiles, &mut settings)?;
    let signed = tempfile::tempdir()?;
    let payload = signed.path().join("Payload");
    fs::create_dir(&payload)?;
    let destination = payload.join(app.file_name().ok_or("Нет имени пакета .app.")?);
    UnifiedSigner::new(settings)
        .sign_bundle(&app, &destination)
        .map_err(|error| format!("Не удалось подписать IPA. {error}"))?;
    verify_output(&destination, identity, &code)?;
    archive::pack(signed.path(), &destination, output, &code.binaries)
}

/// Returns NULL on success, otherwise an owned UTF-8 diagnostic.
///
/// # Safety
/// All pointers must reference valid, null-terminated UTF-8 strings for the call's duration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontur_sign(
    ipa: *const c_char,
    identity: *const c_char,
    profiles_json: *const c_char,
    password: *const c_char,
    output: *const c_char,
) -> *mut c_char {
    let result = catch_unwind(|| -> Result<()> {
        let args = [ipa, identity, profiles_json, password, output].map(|ptr| {
            if ptr.is_null() {
                return fail("Не переданы файлы для подписи.");
            }
            Ok(unsafe { CStr::from_ptr(ptr) }.to_str()?)
        });
        let [ipa, identity, profiles_json, password, output] = args;
        let profiles: Vec<PathBuf> = serde_json::from_str(profiles_json?)?;
        sign_ipa(
            Path::new(ipa?),
            Path::new(identity?),
            &profiles,
            password?,
            Path::new(output?),
        )
    });
    let error = match result {
        Ok(Ok(())) => return std::ptr::null_mut(),
        Ok(Err(error)) => error.to_string(),
        Err(_) => "Ядро не смогло обработать этот файл.".to_owned(),
    };
    CString::new(error.replace('\0', "�"))
        .expect("NUL bytes removed")
        .into_raw()
}

/// # Safety
/// Pass only a pointer returned by kontur_sign, once, or NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kontur_free_error(error: *mut c_char) {
    if !error.is_null() {
        drop(unsafe { CString::from_raw(error) });
    }
}
