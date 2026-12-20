import SwiftUI

@main
@MainActor
struct CVEIntelApp: App {
    @UIApplicationDelegateAdaptor(PushController.self) private var push
    @Environment(\.scenePhase) private var phase
    @State private var library: Library?
    @State private var startupError: String?

    var body: some Scene {
        WindowGroup {
            Group {
                if let library {
                    RootView()
                        .environment(library)
                        .environmentObject(push)
                        .task(id: phase) {
                            if phase == .active { await push.becameActive() }
                        }
                } else if let startupError {
                    ContentUnavailableView {
                        Label("无法打开本地资料", systemImage: "externaldrive.badge.exclamationmark")
                    } description: {
                        Text(startupError)
                    } actions: {
                        Button("重试") { Task { await start() } }
                    }
                } else {
                    ProgressView("正在打开本地资料").task { await start() }
                }
            }
            .tint(Color.intel)
        }
    }

    private func start() async {
        do {
            let opened = try Library(container: Library.makeContainer())
            await opened.provider.preferCVEServices(opened.settings.preferCVEServices)
            push.bind(opened)
            library = opened
        } catch {
            startupError = error.localizedDescription
        }
    }
}

private struct RootView: View {
    @Environment(Library.self) private var library

    var body: some View {
        @Bindable var library = library
        TabView {
            NavigationStack { FeedView() }
                .tabItem { Label("情报", systemImage: "waveform.path.ecg") }
            NavigationStack { FeedView(search: true) }
                .tabItem { Label("搜索", systemImage: "magnifyingglass") }
            NavigationStack { FavoritesView() }
                .tabItem { Label("收藏", systemImage: "bookmark") }
            NavigationStack { DirectoryView() }
                .tabItem { Label("CNA", systemImage: "building.2") }
            NavigationStack { SettingsView() }
                .tabItem { Label("设置", systemImage: "gearshape") }
        }
        .sheet(item: $library.pushed) { notice in
            NavigationStack {
                DetailView(id: notice.id, fromNotification: true)
                    .id(notice.id)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button("完成") { library.pushed = nil }
                        }
                    }
            }
        }
        .alert("本地资料", isPresented: Binding(get: { library.failure != nil }, set: { if !$0 { library.failure = nil } })) {
            Button("好") { library.failure = nil }
        } message: { Text(library.failure ?? "") }
    }
}
