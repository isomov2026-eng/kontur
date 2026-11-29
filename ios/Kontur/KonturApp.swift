import SwiftUI

@main
struct KonturApp: App {
    init() {
        SigningService.prepareSession()
    }

    var body: some Scene {
        WindowGroup {
            SigningScreen()
        }
    }
}
