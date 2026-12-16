import SwiftUI
import WebKit

struct WebView: UIViewRepresentable {
    func makeUIView(context: Context) -> WKWebView {
        let w = WKWebView()
        w.allowsBackForwardNavigationGestures = true
        w.load(URLRequest(url: URL(string: "https://idoctor-downloader-production.up.railway.app/?app=1")!))
        return w
    }
    func updateUIView(_ uiView: WKWebView, context: Context) {}
}

@main
struct idoctorhubApp: App {
    var body: some Scene {
        WindowGroup {
            WebView().ignoresSafeArea()
                .preferredColorScheme(.dark)
        }
    }
}
