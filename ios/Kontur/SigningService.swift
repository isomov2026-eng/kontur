import Foundation

enum SigningService {
    struct Request: Sendable {
        let ipa: URL
        let certificate: URL
        let profiles: [URL]
        let password: String
    }

    struct Issue: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private static let sessionDirectory = FileManager.default.temporaryDirectory
        .appendingPathComponent("Kontur", isDirectory: true)
    private static let importsDirectory = sessionDirectory.appendingPathComponent("imports", isDirectory: true)

    static func prepareSession() {
        try? FileManager.default.removeItem(at: sessionDirectory)
    }

    static func keepPickerCopy(_ source: URL, allowedExtensions: [String],
                               maximumSize: Int, existingProfiles: [URL]) throws -> URL? {
        let name = source.lastPathComponent
        guard source.isFileURL, allowedExtensions.contains(source.pathExtension.lowercased()) else {
            let formats = allowedExtensions.map { ".\($0)" }.joined(separator: " или ")
            throw Issue(message: "Выберите файл с расширением \(formats).")
        }

        let metadata = try source.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard metadata.isRegularFile == true, metadata.isSymbolicLink != true, let size = metadata.fileSize else {
            throw Issue(message: "«\(name)» нужно выбрать как обычный файл.")
        }
        guard size > 0, size <= maximumSize else {
            throw Issue(message: size == 0 ? "Файл «\(name)» пуст." : "Файл «\(name)» слишком большой.")
        }

        let manager = FileManager.default
        if existingProfiles.contains(where: { manager.contentsEqual(atPath: $0.path, andPath: source.path) }) {
            return nil
        }
        guard existingProfiles.count < 32 else {
            throw Issue(message: "За один раз можно использовать до 32 профилей.")
        }

        let folder = importsDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let destination = folder.appendingPathComponent(name)
        try manager.createDirectory(at: folder, withIntermediateDirectories: true)
        do {
            // Import mode gives us a temporary copy inside this app's sandbox.
            try manager.moveItem(at: source, to: destination)
            return destination
        } catch {
            try? manager.removeItem(at: folder)
            throw Issue(message: "Не удалось импортировать «\(name)». \(error.localizedDescription)")
        }
    }

    static func removeImportedFile(_ url: URL) {
        let folder = url.deletingLastPathComponent()
        guard folder.deletingLastPathComponent().standardizedFileURL == importsDirectory.standardizedFileURL else {
            return
        }
        try? FileManager.default.removeItem(at: folder)
    }

    static func sign(_ request: Request) throws -> URL {
        let manager = FileManager.default
        let job = sessionDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let output = job.appendingPathComponent("output", isDirectory: true)
        try manager.createDirectory(at: output, withIntermediateDirectories: true)
        var succeeded = false
        defer {
            if !succeeded { try? manager.removeItem(at: job) }
        }

        let name = request.ipa.deletingPathExtension().lastPathComponent.prefix(64)
        let destination = output.appendingPathComponent("\(name)-signed.ipa")
        let profilePaths = String(decoding: try JSONEncoder().encode(request.profiles.map { $0.path }),
                                  as: UTF8.self)
        if request.password.utf8.contains(0) {
            throw Issue(message: "В пароле есть недопустимый символ.")
        }
        let problem = kontur_sign(request.ipa.path, request.certificate.path, profilePaths,
                                  request.password, destination.path)
        if let problem {
            defer { kontur_free_error(problem) }
            throw Issue(message: String(cString: problem))
        }
        succeeded = true
        return destination
    }
}
