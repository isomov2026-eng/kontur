import CoreTransferable
import SwiftUI
import UIKit
import UniformTypeIdentifiers

private struct Palette {
    let dark: Bool
    var background: Color { Color(hex: dark ? 0x101918 : 0xF0F5F0) }
    var surface: Color { Color(hex: dark ? 0x192523 : 0xFFFFFF) }
    var text: Color { Color(hex: dark ? 0xF2FAF6 : 0x182721) }
    var secondary: Color { Color(hex: dark ? 0xB4C7BF : 0x4F6158) }
    var stroke: Color { Color(hex: dark ? 0x34473E : 0xD9E5DC) }
    var soft: Color { Color(hex: dark ? 0x263C31 : 0xE6F0E7) }
    var accent: Color { Color(hex: dark ? 0xC5F593 : 0x24543C) }
    var onAccent: Color { Color(hex: dark ? 0x18271B : 0xFFFFFF) }
    var alert: Color { Color(hex: dark ? 0xFFC1B0 : 0x8E3022) }
    var alertBackground: Color { Color(hex: dark ? 0x362521 : 0xFCEDE8) }
    static let heroMint = Color(hex: 0xC5F593)
}

private extension Color {
    init(hex: UInt32) {
        self.init(red: Double((hex >> 16) & 255) / 255,
                  green: Double((hex >> 8) & 255) / 255,
                  blue: Double(hex & 255) / 255)
    }
}

private struct SignedIPA: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(exportedContentType: UTType(importedAs: "org.kontur.ipa")) {
            SentTransferredFile($0.url)
        }
    }
}

private enum Input: CaseIterable, Identifiable, Hashable {
    case ipa, certificate, profiles

    var id: Self { self }

    var title: String {
        switch self {
        case .ipa: "Приложение"
        case .certificate: "Сертификат"
        case .profiles: "Профили Apple"
        }
    }

    var placeholder: String {
        switch self {
        case .ipa: "Выберите файл .ipa"
        case .certificate: "Выберите .p12 или .pfx"
        case .profiles: "Выберите .mobileprovision"
        }
    }

    var fileExtensions: [String] {
        switch self {
        case .ipa: ["ipa"]
        case .certificate: ["p12", "pfx"]
        case .profiles: ["mobileprovision"]
        }
    }

    var contentTypes: [UTType] {
        fileExtensions.flatMap {
            UTType.types(tag: $0, tagClass: .filenameExtension, conformingTo: nil)
        } + [.data]
    }

    var maximumSize: Int {
        self == .ipa ? 4 * 1024 * 1024 * 1024 : 4 * 1024 * 1024
    }

    var icon: String {
        switch self {
        case .ipa: "shippingbox"
        case .certificate: "key.horizontal"
        case .profiles: "doc.badge.checkmark"
        }
    }
}

struct SigningScreen: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var ipa: URL?
    @State private var certificate: URL?
    @State private var profiles: [URL] = []
    @State private var password = ""
    @State private var picking: Input?
    @State private var importing = false
    @State private var busy = false
    @State private var output: URL?
    @State private var issue: String?
    @FocusState private var passwordFocused: Bool
    @AccessibilityFocusState private var feedbackFocused: Bool

    private var colors: Palette { Palette(dark: colorScheme == .dark) }
    private var isWorking: Bool { importing || busy }
    private var count: Int {
        [ipa != nil, certificate != nil, !profiles.isEmpty].filter { $0 }.count
    }

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    header
                    hero
                    inputs
                    if issue != nil || output != nil {
                        feedback.id("feedback")
                    }
                }
                .frame(maxWidth: 500)
                .padding(.horizontal, 22)
                .padding(.top, 12)
                .padding(.bottom, 20)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(colors.background.ignoresSafeArea())
            .safeAreaInset(edge: .bottom, spacing: 0) {
                if !passwordFocused {
                    actionBar
                }
            }
            .onChange(of: issue) {
                if issue != nil { revealFeedback(using: proxy) }
            }
            .onChange(of: output) {
                if output != nil { revealFeedback(using: proxy) }
            }
        }
        .sheet(item: $picking) { field in
            DocumentPicker(contentTypes: field.contentTypes) { url in
                picking = nil
                if let url {
                    importFile(url, for: field)
                }
            }
        }
        .tint(colors.accent)
    }

    private var header: some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.seal")
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(colors.accent)
                .frame(width: 36, height: 36)
                .background(colors.soft, in: RoundedRectangle(cornerRadius: 11))
                .accessibilityHidden(true)
            Text("Контур")
                .font(.title3.weight(.bold))
                .foregroundStyle(colors.text)
                .accessibilityAddTraits(.isHeader)
        }
    }

    private var hero: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("Подпись IPA")
                .font(.largeTitle.weight(.bold))
                .accessibilityAddTraits(.isHeader)
            Text("Подпишите приложение своим сертификатом Apple.")
                .font(.subheadline)
                .foregroundStyle(Color(hex: 0xD5E8D8))
                .fixedSize(horizontal: false, vertical: true)
            Label("На устройстве", systemImage: "lock")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Palette.heroMint)
                .padding(.top, 8)
        }
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(21)
        .background {
            GeometryReader { geometry in
                ZStack(alignment: .topTrailing) {
                    LinearGradient(colors: [Color(hex: 0x122A23), Color(hex: 0x1B402F)],
                                   startPoint: .bottomLeading, endPoint: .topTrailing)
                    Canvas { context, size in
                        for index in 0..<7 {
                            let side = CGFloat(46 + index * 16)
                            let rect = CGRect(x: size.width - 26 - side / 2,
                                              y: 31 - side / 2, width: side, height: side)
                            let rounded = Path(roundedRect: rect, cornerRadius: side * 0.27)
                            let rotation = CGAffineTransform(translationX: -rect.midX, y: -rect.midY)
                                .concatenating(CGAffineTransform(rotationAngle: .pi / 4))
                                .concatenating(CGAffineTransform(translationX: rect.midX, y: rect.midY))
                            context.stroke(rounded.applying(rotation),
                                           with: .color(Palette.heroMint.opacity(0.25 - Double(index) * 0.022)),
                                           lineWidth: 0.85)
                        }
                    }
                    .frame(width: min(geometry.size.width * 0.40, 155))
                    .accessibilityHidden(true)
                }
            }
        }
        .clipShape(RoundedRectangle(cornerRadius: 23))
    }

    private var inputs: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("Файлы для подписи")
                    .font(.headline)
                    .foregroundStyle(colors.text)
                    .accessibilityAddTraits(.isHeader)
                Spacer(minLength: 8)
                Text("\(count) из 3")
                    .font(.footnote.monospacedDigit().weight(.semibold))
                    .foregroundStyle(colors.secondary)
                    .accessibilityLabel("Выбрано файловых групп: \(count) из 3")
            }
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Input.allCases, id: \.self) { field in
                    fileRow(field)
                    if field != .profiles {
                        Divider().overlay(colors.stroke).padding(.leading, 56)
                    }
                }
                if !profiles.isEmpty {
                    Button("Очистить список профилей", role: .destructive) {
                        profiles.forEach(SigningService.removeImportedFile)
                        profiles = []
                        issue = nil
                        output = nil
                    }
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(colors.alert)
                    .frame(minHeight: 44, alignment: .leading)
                    .padding(.horizontal, 14)
                    .disabled(isWorking)
                }
            }
            .background(colors.surface, in: RoundedRectangle(cornerRadius: 19))
            .overlay { RoundedRectangle(cornerRadius: 19).strokeBorder(colors.stroke).allowsHitTesting(false) }

            if certificate != nil {
                passwordField
            }
        }
    }

    private func selection(_ field: Input) -> String? {
        switch field {
        case .ipa: ipa?.lastPathComponent
        case .certificate: certificate?.lastPathComponent
        case .profiles:
            if profiles.isEmpty { nil }
            else if profiles.count == 1 { profiles[0].lastPathComponent }
            else { "Выбрано: \(profiles.count)" }
        }
    }

    private func fileRow(_ field: Input) -> some View {
        let selected = selection(field)
        return Button {
            passwordFocused = false
            picking = field
        } label: {
            HStack(spacing: 12) {
                Image(systemName: field.icon)
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(colors.accent)
                    .frame(width: 36, height: 36)
                    .background(colors.soft, in: RoundedRectangle(cornerRadius: 11))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(field.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(colors.text)
                    Text(selected ?? field.placeholder)
                        .font(.footnote)
                        .foregroundStyle(colors.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }
                Spacer(minLength: 5)
                Image(systemName: selected == nil || field == .profiles ? "plus.circle" : "checkmark.circle")
                    .font(.system(size: 19, weight: .medium))
                    .foregroundStyle(colors.accent)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .frame(minHeight: 57)
            .contentShape(Rectangle())
        }
        .buttonStyle(PressFeedback())
        .disabled(isWorking)
        .accessibilityLabel(field.title)
        .accessibilityValue(selected ?? field.placeholder)
        .accessibilityHint(field == .profiles ? "Добавить один профиль из приложения «Файлы»" : "Открыть приложение «Файлы»")
    }

    private var passwordField: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text("Пароль сертификата")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(colors.text)
            SecureField("Оставьте пустым, если пароля нет", text: $password)
                .font(.subheadline)
                .textContentType(.password)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.done)
                .onSubmit { passwordFocused = false }
                .focused($passwordFocused)
                .accessibilityLabel("Пароль сертификата")
                .frame(minHeight: 46)
                .padding(.horizontal, 12)
                .background(colors.surface, in: RoundedRectangle(cornerRadius: 12))
                .overlay {
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(passwordFocused ? colors.accent : colors.stroke)
                        .allowsHitTesting(false)
                }
        }
        .disabled(isWorking)
    }

    private var feedback: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let issue {
                Label("Не удалось продолжить", systemImage: "exclamationmark.circle")
                    .font(.headline)
                    .foregroundStyle(colors.alert)
                Text(issue)
                    .font(.subheadline)
                    .foregroundStyle(colors.text)
                    .textSelection(.enabled)
            }
            if let output {
                Label("IPA подписан", systemImage: "checkmark.circle")
                    .font(.headline)
                    .foregroundStyle(colors.accent)
                Text(output.lastPathComponent)
                    .font(.footnote.monospaced())
                    .foregroundStyle(colors.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                ShareLink(item: SignedIPA(url: output),
                          preview: SharePreview(output.lastPathComponent)) {
                    Label("Сохранить или отправить", systemImage: "square.and.arrow.up")
                        .font(.subheadline.weight(.semibold))
                        .frame(minHeight: 44, alignment: .leading)
                }
                .buttonStyle(PressFeedback())
                .foregroundStyle(colors.accent)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityFocused($feedbackFocused)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(15)
        .background(issue == nil ? colors.surface : colors.alertBackground, in: RoundedRectangle(cornerRadius: 16))
    }

    private var actionBar: some View {
        VStack(spacing: 6) {
            Button(action: startSigning) {
                HStack(spacing: 9) {
                    if isWorking {
                        ProgressView()
                            .tint(count == 3 ? colors.onAccent : colors.secondary)
                            .accessibilityHidden(true)
                        Text(importing ? "Импортируем файл…" : "Подписываем IPA…")
                    } else {
                        Image(systemName: "signature").accessibilityHidden(true)
                        Text("Подписать IPA")
                    }
                }
                .font(.body.weight(.bold))
                .foregroundStyle(count == 3 ? colors.onAccent : colors.secondary)
                .frame(maxWidth: .infinity, minHeight: 52)
                .padding(.horizontal, 10)
                .background(count == 3 ? colors.accent : colors.soft,
                            in: RoundedRectangle(cornerRadius: 16))
            }
            .buttonStyle(PressFeedback())
            .disabled(count != 3 || isWorking)
            .accessibilityHint(count != 3 ? "Сначала добавьте IPA, сертификат и профиль Apple." : "")
        }
        .frame(maxWidth: 500)
        .padding(.horizontal, 22)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity)
        .background(colors.background)
        .overlay(alignment: .top) { Rectangle().fill(colors.stroke).frame(height: 1) }
    }

    private func revealFeedback(using proxy: ScrollViewProxy) {
        Task { @MainActor in
            await Task.yield()
            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.2)) {
                proxy.scrollTo("feedback", anchor: .bottom)
            }
            feedbackFocused = true
        }
    }

    private func importFile(_ url: URL, for field: Input) {
        let extensions = field.fileExtensions
        let maximumSize = field.maximumSize
        let existingProfiles = field == .profiles ? profiles : []
        issue = nil
        importing = true
        Task { @MainActor in
            defer { importing = false }
            do {
                let operation = Task.detached(priority: .userInitiated) {
                    try SigningService.keepPickerCopy(url, allowedExtensions: extensions,
                                                      maximumSize: maximumSize, existingProfiles: existingProfiles)
                }
                guard let imported = try await operation.value else { return }
                switch field {
                case .ipa:
                    if let ipa { SigningService.removeImportedFile(ipa) }
                    ipa = imported
                case .certificate:
                    if let certificate { SigningService.removeImportedFile(certificate) }
                    certificate = imported
                    password = ""
                case .profiles:
                    profiles.append(imported)
                }
                output = nil
            } catch {
                issue = error.localizedDescription
            }
        }
    }

    private func startSigning() {
        guard let ipa, let certificate, !profiles.isEmpty, !isWorking else { return }
        let request = SigningService.Request(ipa: ipa, certificate: certificate,
                                             profiles: profiles, password: password)
        password = ""
        issue = nil
        output = nil
        busy = true
        Task { @MainActor in
            defer { busy = false }
            do {
                output = try await Task.detached(priority: .userInitiated) {
                    try SigningService.sign(request)
                }.value
            } catch {
                issue = error.localizedDescription
            }
        }
    }
}

private struct DocumentPicker: UIViewControllerRepresentable {
    let contentTypes: [UTType]
    let finished: (URL?) -> Void

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIDocumentPickerViewController, context: Context) {}

    func makeCoordinator() -> Coordinator {
        Coordinator(finished: finished)
    }

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let finished: (URL?) -> Void

        init(finished: @escaping (URL?) -> Void) {
            self.finished = finished
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            finished(urls.first)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            finished(nil)
        }
    }
}

private struct PressFeedback: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.opacity(configuration.isPressed ? 0.70 : 1)
    }
}
