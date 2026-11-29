use super::*;
use apple_codesign::MachOBinary;
use x509_certificate::{EcdsaCurve, KeyAlgorithm, X509CertificateBuilder};

fn words(buffer: &mut Vec<u8>, values: &[u32]) {
    for word in values {
        buffer.extend(word.to_le_bytes());
    }
}

fn name(buffer: &mut Vec<u8>, value: &str) {
    buffer.extend(value.as_bytes());
    buffer.resize(buffer.len() + 16 - value.len(), 0);
}

fn segment(buffer: &mut Vec<u8>, segment_name: &str, address: u32, offset: u32, section: bool) {
    let size = if section { 4096 } else { 16 };
    let protection = if section { 5 } else { 1 };
    words(buffer, &[0x19, if section { 152 } else { 72 }]); // LC_SEGMENT_64
    name(buffer, segment_name);
    words(buffer, &[address, 1, 4096, 0, offset, 0, size, 0]);
    words(buffer, &[protection, protection, u32::from(section), 0]);
    if section {
        name(buffer, "__text");
        name(buffer, "__TEXT");
        words(
            buffer,
            &[1024, 1, 4, 0, 1024, 2, 0, 0, 0x8000_0400, 0, 0, 0],
        );
    }
}

// An ARM64 Mach-O fixture used as data. It is never run.
fn macho(file_type: u32) -> Vec<u8> {
    let mut data = Vec::new();
    words(
        &mut data,
        &[0xfeed_facf, CPU_TYPE_ARM64, 0, file_type, 3, 248, 0, 0],
    );
    segment(&mut data, "__TEXT", 0, 0, true);
    segment(&mut data, "__LINKEDIT", 4096, 4096, false);
    words(
        &mut data,
        &[0x32, 24, PLATFORM_IOS, 0x0011_0000, 0x0011_0000, 0],
    );
    data.resize(1024, 0);
    words(&mut data, &[0xd65f_03c0]); // ret
    data.resize(4112, 0);
    data
}

fn bundle(path: &Path, id: &str, executable: &str, package: &str) -> Result<()> {
    fs::create_dir_all(path)?;
    Value::Dictionary(Dictionary::from_iter([
        ("CFBundleIdentifier", Value::String(id.to_owned())),
        ("CFBundleExecutable", Value::String(executable.to_owned())),
        ("CFBundlePackageType", Value::String(package.to_owned())),
    ]))
    .to_file_xml(path.join("Info.plist"))?;
    fs::write(
        path.join(executable),
        macho(if package == "FMWK" {
            MH_DYLIB
        } else {
            MH_EXECUTE
        }),
    )?;
    Ok(())
}

#[test]
fn signs_archive_with_framework_and_extension() -> Result<()> {
    let source = tempfile::tempdir()?;
    let app = source.path().join("Payload/Smoke.app");
    bundle(&app, "org.kontur.test", "Smoke", "APPL")?;
    bundle(
        &app.join("PlugIns/Widget.appex"),
        "org.kontur.test.widget",
        "Widget",
        "XPC!",
    )?;
    bundle(
        &app.join("Frameworks/Library.framework"),
        "org.kontur.library",
        "Library",
        "FMWK",
    )?;
    fs::write(app.join("Frameworks/libLoose.dylib"), macho(MH_DYLIB))?;
    let original = source.path().join("source.ipa");
    archive::pack(source.path(), &app, &original, &HashSet::new())?;

    let (identity, key) = X509CertificateBuilder::default()
        .create_with_random_keypair(KeyAlgorithm::Ecdsa(EcdsaCurve::Secp256r1))?;
    let mut settings = SigningSettings::default();
    settings.set_signing_key(&key, identity.clone());
    settings.set_team_id("TESTTEAM00");
    let profiles = [
        Profile::fixture("org.kontur.test", "test main profile"),
        Profile::fixture("org.kontur.test.widget", "test widget profile"),
    ];
    let output = source.path().join("signed.ipa");
    sign_with_profiles(&original, &output, &identity, &profiles, settings)?;
    let unpacked = tempfile::tempdir()?;
    let signed = archive::unpack(&output, unpacked.path())?;
    assert_eq!(
        fs::read(signed.join("embedded.mobileprovision"))?,
        b"test main profile"
    );
    assert_eq!(
        fs::read(signed.join("PlugIns/Widget.appex/embedded.mobileprovision"))?,
        b"test widget profile"
    );
    assert!(signed.join("_CodeSignature/CodeResources").is_file());
    let data = fs::read(signed.join("Smoke"))?;
    let slice = MachOBinary::parse(&data)?;
    assert_eq!(
        read_entitlements(&slice)?["application-identifier"].as_string(),
        Some("TESTTEAM00.org.kontur.test")
    );
    Ok(())
}
