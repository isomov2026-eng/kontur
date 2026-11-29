# Контур

Приложение для локальной подписи IPA на iPhone с iOS 17 и новее. Ядро на Rust проверяет сертификат и профили Apple, переподписывает Mach-O и ресурсы приложения и собирает новый IPA. Интерфейс на SwiftUI использует системные «Файлы» и меню «Поделиться».

## Сборка на Mac

1. Установите Xcode и Rust через rustup. Для проекта нужен Rust 1.88 или новее.
2. В Терминале добавьте цель для iPhone.

   ```sh
   rustup target add aarch64-apple-ios
   ```

   Для запуска интерфейса в симуляторе добавьте `aarch64-apple-ios-sim` на Mac с Apple Silicon или `x86_64-apple-ios` на Intel.
3. Откройте `ios/Kontur.xcodeproj`. В цели **Kontur**, на вкладке **Signing & Capabilities**, выберите свою команду Apple и задайте уникальный **Bundle Identifier** для самого «Контура».
4. Выберите подключённый iPhone и нажмите **Run**. Xcode автоматически соберёт библиотеку Rust. При первой сборке Cargo скачает зависимости.

## Сборка через GitHub Actions

GitHub запускает Xcode на своём macOS-раннере. Отправьте содержимое папки `Kontur` в основную ветку репозитория. Папки `ios`, `core` и `.github` должны лежать в корне. [Раннер macOS 15](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-arm64-Readme.md)

Если репозиторий на GitHub пустой, откройте PowerShell в распакованной папке `Kontur` и выполните:

```powershell
git init -b main
git add .
git commit -m "Add Kontur iPhone app"
git remote add origin https://github.com/USERNAME/REPOSITORY.git
git push -u origin main
```

Замените `USERNAME/REPOSITORY` адресом своего репозитория.

На GitHub откройте **Actions → Build Kontur → Run workflow**, выберите основную ветку и один из режимов. Файл появится в разделе **Artifacts** завершённого запуска. [Ручной запуск workflow](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

- **`simulator`** — архив `Kontur-Simulator.zip` для симулятора iOS на Mac с Apple Silicon. Секреты не нужны.
- **`iphone_unsigned`** — `Kontur-unsigned.ipa` для физического iPhone. Секреты GitHub не нужны. IPA нужно подписать перед установкой. На Windows для этого можно использовать [AltStore Classic](https://faq.altstore.io/altstore-classic/how-to-install-altstore-windows).
- **`iphone`** — подписанный `Kontur.ipa` для зарегистрированного iPhone. Нужны сертификат с закрытым ключом и профиль Apple для самого «Контура».

### Секреты для подписанного IPA

Получите сертификат **Apple Development** или **Apple Distribution** и соответствующий профиль **Development** или **Ad Hoc**. Профиль должен содержать этот сертификат, точный App ID для «Контура» и UDID вашего iPhone. Workflow берёт Bundle ID из профиля. [Профили Development](https://developer.apple.com/help/account/provisioning-profiles/create-a-development-provisioning-profile/) · [Профили Ad Hoc](https://developer.apple.com/help/account/provisioning-profiles/create-an-ad-hoc-provisioning-profile)

В репозитории откройте **Settings → Secrets and variables → Actions → New repository secret** и создайте три секрета.

| Имя | Значение |
|---|---|
| `BUILD_CERTIFICATE_BASE64` | Файл сертификата `.p12` в Base64 |
| `P12_PASSWORD` | Пароль, заданный при экспорте `.p12` |
| `BUILD_PROVISION_PROFILE_BASE64` | Файл профиля `.mobileprovision` в Base64 |

Эти команды PowerShell по очереди копируют значения файлов в буфер обмена. После каждой команды вставьте значение в соответствующий секрет GitHub. Держите оригиналы файлов вне репозитория. [Подпись Xcode в GitHub Actions](https://docs.github.com/en/actions/how-tos/deploy/deploy-to-third-party-platforms/sign-xcode-applications)

```powershell
Set-Clipboard ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path '.\certificate.p12').Path)))
Set-Clipboard ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path '.\Kontur.mobileprovision').Path)))
```

Запустите режим `iphone`, скачайте `Kontur.ipa` и установите его на зарегистрированный iPhone, например через Apple Configurator на Mac. [Установка IPA](https://developer.apple.com/documentation/xcode/distributing-your-app-to-registered-devices/)

## Подпись и экспорт

1. В «Контуре» выберите незашифрованный IPA из сборки разработчика для iPhone.
2. Добавьте сертификат **Apple Development** или **Apple Distribution** в формате `.p12` или `.pfx` с закрытым ключом и введите пароль, если он задан.
3. Добавьте действующий профиль **Development** или **Ad Hoc**. Профиль должен содержать выбранный сертификат и разрешать исходный Bundle ID приложения. Для расширений добавьте соответствующие профили по одному, повторно нажимая **«Профили Apple»**. Профиль с точным Bundle ID имеет приоритет перед шаблоном.
4. Нажмите **«Подписать IPA»**, оставьте приложение открытым до завершения и выберите **«Сохранить или отправить»**. В меню можно сохранить `*-signed.ipa` в «Файлы» или передать его на компьютер.

Результат предназначен для зарегистрированных устройств, указанных в профиле Apple. На Mac его можно установить через **Devices and Simulators** в Xcode. [Установка на зарегистрированные устройства](https://developer.apple.com/documentation/xcode/distributing-your-app-to-registered-devices)

### Совместимость

- Поддерживаются ARM64-приложения для физического iPhone, встроенные фреймворки, динамические библиотеки и расширения `.appex` с разрешёнными профилями.
- Bundle ID сохраняется. Для возможностей вроде Push Notifications и App Groups нужны совпадающие разрешения в новом профиле.
- Зашифрованные пакеты из App Store, вложенные приложения Watch, App Clips и пакеты с символическими ссылками не поддерживаются.
- Подпись работает локально. Проверяются подпись профиля, соответствие сертификата и сроки действия. Статус отзыва сертификата определяется системой при проверке приложения на устройстве.

## Проверка ядра

```sh
cargo test --locked --manifest-path core/Cargo.toml
```

Тесты проверяют работу с архивом IPA, разрешения профиля и подпись синтетического пакета с фреймворком, динамической библиотекой и расширением. Тестовый ключ предназначен для проверки механизма подписи. Для проверки установки используйте собственный IPA и действующие сертификат и профили Apple.
