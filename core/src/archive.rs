use crate::{Result, fail};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use walkdir::WalkDir;
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const MAX_UNPACKED: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 50_000;

pub fn unpack(input: &Path, staging: &Path) -> Result<PathBuf> {
    let mut archive = ZipArchive::new(File::open(input)?)
        .map_err(|_| "Файл не открывается как IPA. Выберите исправный архив .ipa.")?;
    if archive.len() > MAX_ENTRIES {
        return fail("В IPA слишком много файлов.");
    }
    let mut seen = HashSet::new();
    let mut spellings = HashMap::new();
    let mut total = 0;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name().trim_end_matches('/');
        let mut parts = name.split('/');
        if parts.next() != Some("Payload") {
            continue;
        }
        if name.len() > 2048
            || entry.enclosed_name().is_none()
            || parts.clone().any(|part| {
                part.is_empty()
                    || part == "."
                    || part == ".."
                    || part.ends_with(['.', ' '])
                    || part
                        .chars()
                        .any(|c| c.is_control() || "\\:*?\"<>|".contains(c))
            })
            || entry.is_symlink()
            || entry
                .unix_mode()
                .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o040000 | 0o100000))
        {
            return fail("IPA содержит недопустимый путь, ссылку или специальный файл.");
        }
        if !seen.insert(name.to_lowercase()) {
            return fail("В IPA есть повторяющиеся имена файлов.");
        }
        let mut path = staging.join("Payload");
        for part in parts {
            path.push(part);
            let spelling = path.to_string_lossy().into_owned();
            let stored = spellings
                .entry(spelling.to_lowercase())
                .or_insert_with(|| spelling.clone());
            if *stored != spelling {
                return fail("В IPA есть имена, различающиеся только регистром.");
            }
        }
        if entry.is_dir() {
            fs::create_dir_all(&path)?;
            continue;
        }
        if path == staging.join("Payload") || entry.size() > MAX_UNPACKED - total {
            return fail("Некорректный Payload или объём распаковки больше 4 ГиБ.");
        }
        fs::create_dir_all(path.parent().expect("entry has a parent"))?;
        let mut target = File::create_new(path)?;
        let expected = entry.size();
        let written = io::copy(&mut entry.by_ref().take(expected + 1), &mut target)?;
        if written != expected {
            return fail("Размер файла внутри IPA не совпадает с данными архива.");
        }
        total += written;
    }

    let payload = staging.join("Payload");
    if !payload.is_dir() {
        return fail("В архиве нет папки Payload.");
    }
    let mut apps = Vec::new();
    for entry in fs::read_dir(payload)? {
        let entry = entry?;
        if entry.path().extension().is_some_and(|ext| ext == "app") && entry.file_type()?.is_dir() {
            apps.push(entry.path());
        }
    }
    if apps.len() != 1 {
        return fail("В папке Payload должен быть один основной пакет .app.");
    }
    Ok(apps.remove(0))
}

pub fn pack(root: &Path, app: &Path, output: &Path, executables: &HashSet<PathBuf>) -> Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent)?;
    let mut archive = ZipWriter::new(temporary.as_file_mut());
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(3));
    archive.add_directory("Payload/", options.unix_permissions(0o755))?;
    for entry in WalkDir::new(app).sort_by_file_name() {
        let entry = entry?;
        let relative = entry.path().strip_prefix(root)?;
        let name = relative
            .to_str()
            .ok_or("Имя файла не в UTF-8.")?
            .replace('\\', "/");
        if entry.file_type().is_dir() {
            archive.add_directory(name, options.unix_permissions(0o755))?;
        } else if entry.file_type().is_file() {
            let executable = executables.contains(entry.path().strip_prefix(app)?);
            archive.start_file(
                name,
                options
                    .unix_permissions(if executable { 0o755 } else { 0o644 })
                    .large_file(entry.metadata()?.len() >= u32::MAX as u64),
            )?;
            io::copy(&mut File::open(entry.path())?, &mut archive)?;
        } else {
            return fail("В подписанном пакете обнаружен неподдерживаемый тип файла.");
        }
    }
    archive.finish()?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn pack_and_unpack_preserve_payload_and_executable_mode() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let app = temp.path().join("Payload/Test.app");
        fs::create_dir_all(&app)?;
        fs::write(app.join("Test"), b"executable")?;
        fs::write(app.join("Info.plist"), b"metadata")?;
        let archive = temp.path().join("Test.ipa");
        pack(
            temp.path(),
            &app,
            &archive,
            &HashSet::from([PathBuf::from("Test")]),
        )?;
        let mut zip = ZipArchive::new(File::open(&archive)?)?;
        assert_eq!(
            zip.by_name("Payload/Test.app/Test")?.unix_mode().unwrap() & 0o777,
            0o755
        );
        assert_eq!(
            zip.by_name("Payload/Test.app/Info.plist")?
                .unix_mode()
                .unwrap()
                & 0o777,
            0o644
        );
        let extracted = unpack(&archive, &temp.path().join("copy"))?;
        assert_eq!(fs::read(extracted.join("Test"))?, b"executable");
        assert!(pack(temp.path(), &app, &archive, &HashSet::new()).is_err());
        Ok(())
    }

    #[test]
    fn rejects_escaping_paths_and_case_collisions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for names in [
            ["Payload/Test.app/Test", "Payload/../outside"],
            ["Payload/Test.app/Test", "Payload/test.app/Info.plist"],
            ["Payload/Test.app/Test", "Payload/Test.app/test"],
        ] {
            let archive = temp.path().join("unsafe.ipa");
            let mut zip = ZipWriter::new(File::create(&archive)?);
            for name in names {
                zip.start_file(name, SimpleFileOptions::default())?;
                zip.write_all(b"x")?;
            }
            zip.finish()?;
            let staging = tempfile::tempdir_in(temp.path())?;
            assert!(unpack(&archive, staging.path()).is_err());
            assert!(!temp.path().join("outside").exists());
        }
        Ok(())
    }
}
