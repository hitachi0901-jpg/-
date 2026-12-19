import SwiftUI
import AuthenticationServices
import Security
import UIKit
import ImageIO

struct Entry: Codable, Identifiable, Hashable {
    let name: String
    let isfolder: Bool
    let folderid: Int64?
    let fileid: Int64?
    let contents: [Entry]?
    var id: String { isfolder ? "d\(folderid ?? -1)" : "f\(fileid ?? -1)" }
    var image: Bool { !isfolder && ["jpg", "jpeg", "png", "webp"].contains((name as NSString).pathExtension.lowercased()) }
}
// Keep only identifiers and names, rather than saving an entire folder tree.
struct ReadingSession: Codable, Identifiable {
    let root: Int64
    let volume: Entry
    let siblings: [Entry]
    var id: String { "\(root):\(volume.id)" }
}
struct Reply: Decodable { let result: Int; let error: String?; let metadata: Entry?; let hosts: [String]?; let path: String? }
struct Credential: Codable { let token: String; let host: String; let uid: String }
struct CloudError: LocalizedError { let message: String; var errorDescription: String? { message } }

@MainActor final class Cloud: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    @Published var credential: Credential?
    @Published var error = ""
    @Published var root: Int64?
    @Published var rootName = ""
    @Published var revision = 0
    private var session: ASWebAuthenticationSession?
    private let cache = NSCache<NSString, UIImage>()
    override init() {
        super.init(); cache.totalCostLimit = 100 * 1024 * 1024
        let query: [String: Any] = [kSecClass as String:kSecClassGenericPassword, kSecAttrService as String:"MangaCloud", kSecAttrAccount as String:"pcloud", kSecReturnData as String:true]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data { credential = try? JSONDecoder().decode(Credential.self, from:data) }
        if let c = credential { let d = UserDefaults.standard; root = (d.object(forKey:"root.\(c.uid)") as? NSNumber)?.int64Value; rootName = d.string(forKey:"name.\(c.uid)") ?? "" }
    }
    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows).first(where: \.isKeyWindow) ?? ASPresentationAnchor()
    }
    func login(_ key: String) {
        guard session == nil else { return }
        let state = UUID().uuidString
        var u = URLComponents(string:"https://my.pcloud.com/oauth2/authorize")!
        u.queryItems = [URLQueryItem(name:"client_id", value:key), .init(name:"response_type", value:"token"), .init(name:"redirect_uri", value:"mangacloud-reader://oauth"), .init(name:"state", value:state)]
        session = ASWebAuthenticationSession(url:u.url!, callbackURLScheme:"mangacloud-reader") { [weak self] url, err in
            Task { @MainActor in
                guard let self else { return }
                defer { self.session = nil }
                do {
                    if err != nil { throw CloudError(message:"認証が中断されました。もう一度ログインしてください。") }
                    guard let url else { throw CloudError(message:"認証結果URLがありません") }
                    let c = try await self.validateCallback(url, expectedState: state)
                    let uid = c.uid
                let base: [String: Any] = [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"MangaCloud",kSecAttrAccount as String:"pcloud"]
                SecItemDelete(base as CFDictionary)
                var add = base; add[kSecValueData as String] = try? JSONEncoder().encode(c); add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                guard SecItemAdd(add as CFDictionary,nil) == errSecSuccess else { self.error = "認証情報を保存できません"; return }
                self.credential = c
                self.root = (UserDefaults.standard.object(forKey:"root.\(uid)") as? NSNumber)?.int64Value
                self.rootName = UserDefaults.standard.string(forKey:"name.\(uid)") ?? ""
                } catch {
                    self.error = (error as? CloudError)?.message ?? "認証確認中に通信または解析エラーが発生しました"
                }
            }
        }
        session?.presentationContextProvider = self
        session?.prefersEphemeralWebBrowserSession = true
        if session?.start() != true { session = nil; error = "ログイン画面を開けません" }
    }
    private func validateCallback(_ url: URL, expectedState: String) async throws -> Credential {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == "mangacloud-reader", parts.host?.lowercased() == "oauth" else {
            throw CloudError(message:"認証の戻り先が一致しません")
        }
        var values: [String: String] = [:]
        var items = parts.queryItems ?? []
        if let fragment = parts.percentEncodedFragment, !fragment.isEmpty {
            var parser = URLComponents()
            parser.percentEncodedQuery = fragment
            items += parser.queryItems ?? []
        }
        for item in items {
            guard let value = item.value else { continue }
            if let previous = values[item.name], previous != value {
                throw CloudError(message:"認証応答に重複した項目があります")
            }
            values[item.name] = value
        }
        guard values["state"] == expectedState else {
            throw CloudError(message: values["state"] == nil ? "認証応答に state がありません（安全のため中止）" : "認証応答の state が一致しません（安全のため中止）")
        }
        if values["error"] != nil { throw CloudError(message:"pCloud がアクセスを許可しませんでした") }
        guard let token = values["access_token"], !token.isEmpty else {
            throw CloudError(message:"認証応答に access_token がありません。Allow implicit grant を確認してください")
        }
        if let type = values["token_type"], type.lowercased() != "bearer" { throw CloudError(message:"未対応の認証トークン形式です") }
        let locationHost = ["1":"api.pcloud.com", "2":"eapi.pcloud.com"][values["locationid"] ?? ""]
        let host = values["hostname"]?.lowercased() ?? locationHost ?? ""
        guard ["api.pcloud.com", "eapi.pcloud.com"].contains(host), locationHost == nil || locationHost == host else {
            throw CloudError(message:"pCloud のサーバー情報が不正または不足しています")
        }
        struct UserReply: Decodable { let result: Int; let userid: Int64? }
        var request = URLRequest(url: URL(string:"https://\(host)/userinfo")!)
        request.setValue("Bearer \(token)", forHTTPHeaderField:"Authorization")
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let (data, response) = try await URLSession.shared.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { throw CloudError(message:"pCloud のユーザー確認通信に失敗しました") }
        let reply = try JSONDecoder().decode(UserReply.self, from: data)
        guard reply.result == 0, let id = reply.userid, id > 0 else { throw CloudError(message:"pCloud のユーザー確認に失敗しました（APIコード \(reply.result)）") }
        if let uid = values["uid"], Int64(uid) != id { throw CloudError(message:"認証ユーザーIDが一致しません") }
        return Credential(token: token, host: host, uid: String(id))
    }
    func select(_ id: Int64, _ name: String) { guard let c = credential else { return }; root = id; rootName = name; UserDefaults.standard.set(id,forKey:"root.\(c.uid)"); UserDefaults.standard.set(name,forKey:"name.\(c.uid)") }
    func logout() { SecItemDelete([kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"MangaCloud",kSecAttrAccount as String:"pcloud"] as CFDictionary); credential = nil; root = nil; cache.removeAllObjects() }
    private func api(_ method: String, _ args: [URLQueryItem]) async throws -> Reply {
        guard let c = credential else { throw CloudError(message:"ログインしてください") }
        var u = URLComponents(string:"https://\(c.host)/\(method)")!; u.queryItems = args
        var r = URLRequest(url:u.url!); r.setValue("Bearer \(c.token)",forHTTPHeaderField:"Authorization"); r.cachePolicy = .reloadIgnoringLocalCacheData
        let (data,response) = try await URLSession.shared.data(for:r)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw CloudError(message:"通信エラー") }
        let reply = try JSONDecoder().decode(Reply.self,from:data); guard reply.result == 0 else { throw CloudError(message:reply.error ?? "pCloud エラー \(reply.result)") }; return reply
    }
    func list(_ id: Int64) async throws -> [Entry] {
        let r = try await api("listfolder",[.init(name:"folderid",value:String(id))]); return (r.metadata?.contents ?? []).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
    func picture(_ id: Int64, thumb: Bool = false) async throws -> UIImage {
        guard let c = credential else { throw CloudError(message:"ログインしてください") }
        let key = "\(c.uid):\(id):\(thumb)" as NSString
        if let im = cache.object(forKey:key) { return im }
        let r = try await api("getfilelink",[.init(name:"fileid",value:String(id))])
        guard let host = r.hosts?.first, let path = r.path, let url = URL(string:"https://" + host + path), url.scheme == "https" else { throw CloudError(message:"画像URLを取得できません") }
        let (data,response) = try await URLSession.shared.data(from:url)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw CloudError(message:"画像取得に失敗しました") }
        let im: UIImage?
        if thumb, let source = CGImageSourceCreateWithData(data as CFData,nil), let cg = CGImageSourceCreateThumbnailAtIndex(source,0,[kCGImageSourceCreateThumbnailFromImageAlways:true,kCGImageSourceThumbnailMaxPixelSize:360,kCGImageSourceCreateThumbnailWithTransform:true] as CFDictionary) { im = UIImage(cgImage:cg) } else { im = UIImage(data:data) }
        guard let im else { throw CloudError(message:"画像形式に対応していません") }
        try Task.checkCancellation(); cache.setObject(im,forKey:key,cost:Int(im.size.width * im.scale * im.size.height * im.scale * 4)); return im
    }
    private var readingKey: String? {
        guard let c = credential, let root else { return nil }
        return "reading.session.\(c.uid).\(root)"
    }
    func rememberReading(_ volume: Entry, siblings: [Entry]) {
        guard let key = readingKey, let root else { return }
        func compact(_ e: Entry) -> Entry {
            Entry(name:e.name,isfolder:e.isfolder,folderid:e.folderid,fileid:e.fileid,contents:nil)
        }
        let session = ReadingSession(root:root,volume:compact(volume),siblings:siblings.map(compact))
        if let data = try? JSONEncoder().encode(session) { UserDefaults.standard.set(data,forKey:key) }
    }
    func rememberedReading() -> ReadingSession? {
        guard let key = readingKey, let data = UserDefaults.standard.data(forKey:key),
              let saved = try? JSONDecoder().decode(ReadingSession.self,from:data),
              saved.root == root, saved.volume.folderid != nil else { return nil }
        return saved
    }
    func finishReading() {
        if let key = readingKey { UserDefaults.standard.removeObject(forKey:key) }
    }
    func progress(_ id: Int64) -> Int { UserDefaults.standard.integer(forKey:"page.\(credential?.uid ?? "").\(id)") }
    func save(_ id: Int64,_ page: Int) { UserDefaults.standard.set(page,forKey:"page.\(credential?.uid ?? "").\(id)") }
}

@main struct MangaCloudApp: App {
    @StateObject private var cloud = Cloud()
    var body: some Scene { WindowGroup { Home().environmentObject(cloud).preferredColorScheme(.dark) } }
}
struct Home: View {
    @EnvironmentObject var cloud: Cloud
    @AppStorage("appKey") var key = ""
    @State private var choosing = false
    @State private var resume: ReadingSession?
    @State private var didCheckResume = false
    var body: some View {
        NavigationStack {
            Group {
                if cloud.credential == nil {
                    VStack(spacing:20) { Image(systemName:"books.vertical.fill").font(.system(size:64)); Text("Manga Cloud").font(.largeTitle.bold()); TextField("pCloud App key",text:$key).textFieldStyle(.roundedBorder).autocorrectionDisabled().textInputAutocapitalization(.never); Button("pCloudにログイン") { cloud.login(key.trimmingCharacters(in:.whitespacesAndNewlines)) }.buttonStyle(.borderedProminent).disabled(key.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty); Text("初回のみ pCloud の My Apps で App key を作成します。").font(.footnote).foregroundStyle(.secondary) }.padding(30)
                } else if let root = cloud.root, !choosing {
                    Shelf(folder:root,title:"本棚",listOnly:true).id(root).toolbar { ToolbarItem(placement:.topBarTrailing) { Menu { Button("漫画フォルダを変更") { cloud.finishReading(); choosing = true }; Button("ログアウト",role:.destructive) { cloud.finishReading(); cloud.logout() } } label:{ Image(systemName:"gearshape") } } }
                } else { FolderPicker(id:0,name:"pCloud") { id,name in cloud.select(id,name); choosing = false } }
            }
        }
        .task {
            guard !didCheckResume else { return }
            didCheckResume = true
            resume = cloud.rememberedReading()
        }
        .fullScreenCover(item:$resume) { saved in
            NavigationStack {
                VolumeLoader(volumes:saved.siblings,initial:saved.volume,onClose:{
                    cloud.finishReading()
                    resume = nil
                })
                .environmentObject(cloud)
            }.interactiveDismissDisabled()
        }
        .alert("エラー",isPresented:Binding(get:{ !cloud.error.isEmpty },set:{ if !$0 { cloud.error = "" } })) { Button("OK") { cloud.error = "" } } message:{ Text(cloud.error) }
    }
}
struct FolderPicker: View {
    @EnvironmentObject var cloud: Cloud
    let id: Int64; let name: String; let pick: (Int64,String)->Void
    @State private var folders:[Entry] = []; @State private var failure = ""; @State private var loading = true
    var body: some View { List { Button("このフォルダを本棚にする") { pick(id,name) }; if loading { ProgressView() }; if !failure.isEmpty { Text(failure) }; ForEach(folders) { f in NavigationLink(f.name) { FolderPicker(id:f.folderid!,name:f.name,pick:pick) } } }.navigationTitle(name).task { do { folders = try await cloud.list(id).filter { $0.isfolder && $0.folderid != nil } } catch { failure = error.localizedDescription }; loading = false } }
}
struct Shelf: View {
    @EnvironmentObject var cloud: Cloud
    let folder: Int64; let title: String
    var listOnly = false
    var selected: Entry? = nil
    var siblings: [Entry] = []
    @State private var entries:[Entry] = []; @State private var pictures:[Entry] = []; @State private var loading = true; @State private var failure = ""; @State private var search = ""
    var visible:[Entry] { entries.filter { search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) } }
    var body: some View {
        Group {
            if !loading && failure.isEmpty && entries.isEmpty && !pictures.isEmpty, let selected {
                VolumeLoader(volumes:siblings,initial:selected)
            } else {
                ScrollView {
                    if loading { ProgressView().padding() }
                    if !failure.isEmpty { Text(failure); Button("再試行") { Task { await load() } } }
                    if !loading && entries.isEmpty && pictures.isEmpty && failure.isEmpty { ContentUnavailableView("フォルダ・画像がありません",systemImage:"folder") }
                    if !pictures.isEmpty, let selected {
                        NavigationLink("このフォルダの画像を読む (\(pictures.count)枚)") { VolumeLoader(volumes:siblings,initial:selected) }.padding()
                    }
                    if listOnly {
                        LazyVStack(spacing:0) {
                            ForEach(visible) { e in
                                NavigationLink { Shelf(folder:e.folderid!,title:e.name,selected:e,siblings:entries) } label: {
                                    HStack(spacing:14) {
                                        Image(systemName:"folder.fill").foregroundStyle(Color.accentColor)
                                        Text(e.name).foregroundStyle(.primary)
                                        Spacer()
                                        Image(systemName:"chevron.right").font(.caption).foregroundStyle(.secondary)
                                    }.padding(.vertical,14).contentShape(Rectangle())
                                }.buttonStyle(.plain)
                                Divider()
                            }
                        }.padding(.horizontal)
                    } else {
                        LazyVGrid(columns:[GridItem(.adaptive(minimum:105),spacing:15)],spacing:20) {
                            ForEach(visible) { e in
                                NavigationLink { Shelf(folder:e.folderid!,title:e.name,selected:e,siblings:entries) } label:{ Cover(entry:e) }.buttonStyle(.plain)
                            }
                        }.padding()
                    }
                }.navigationTitle(title).searchable(text:$search,prompt:"検索").refreshable { await load() }
            }
        }.task(id:folder) { await load() }
    }
    func load() async {
        loading = true; failure = ""; defer { loading = false }
        do { let items = try await cloud.list(folder); entries = items.filter { $0.isfolder && $0.folderid != nil }; pictures = items.filter { $0.image && $0.fileid != nil } }
        catch { failure = error.localizedDescription }
    }
}
struct Cover: View {
    @EnvironmentObject var cloud: Cloud
    let entry: Entry
    @State private var image: UIImage?
    var body: some View {
        VStack(alignment:.leading,spacing:5) {
            GeometryReader { g in ZStack { RoundedRectangle(cornerRadius:5).fill(.gray.opacity(0.2)); if let image { Image(uiImage:image).resizable().scaledToFit() } else { Image(systemName:"book.closed").font(.title).foregroundStyle(.secondary) } }.frame(width:g.size.width,height:g.size.height).clipped() }.aspectRatio(2/3,contentMode:.fit)
            Text(entry.name).font(.subheadline).lineLimit(2)
            if let id = entry.folderid, cloud.progress(id) > 0 { Text("\(cloud.progress(id)+1)ページ目").font(.caption2).foregroundStyle(.secondary) }
        }.task(id:entry.id) {
            do {
                guard let id = entry.folderid else { return }
                // Bounded depth-first cover lookup; navigation itself has no fixed depth.
                var pending = [id]; var visited = Set<Int64>()
                while let fid = pending.popLast(), visited.count < 12 {
                    try Task.checkCancellation()
                    guard visited.insert(fid).inserted else { continue }
                    let items = try await cloud.list(fid)
                    if let file = items.first(where: { $0.image && $0.fileid != nil })?.fileid { image = try await cloud.picture(file,thumb:true); return }
                    pending.append(contentsOf: items.filter { $0.isfolder }.compactMap { $0.folderid }.reversed())
                }
            } catch {}
        }
    }
}
struct VolumeLoader: View {
    @EnvironmentObject var cloud: Cloud
    let volumes:[Entry]; let initial:Entry
    var onClose: (() -> Void)? = nil
    @State private var current:Entry?
    @State private var pages:[Entry] = []
    @State private var failure = ""
    @State private var loading = true
    @State private var loadedID: String?
    var active:Entry { current ?? initial }
    var nextVolume: Entry? {
        guard let i = volumes.firstIndex(where: { $0.id == active.id }), i+1 < volumes.count else { return nil }
        return volumes[i+1]
    }
    var body: some View {
        Group {
            if loading || loadedID != active.id {
                ProgressView("読み込み中")
            } else if !failure.isEmpty {
                VStack(spacing:16) { Text(failure); Button("再試行") { Task { await load() } } }
            } else if pages.isEmpty {
                ContentUnavailableView("画像がありません",systemImage:"photo")
            } else {
                Reader(volume:active,pages:pages,siblings:volumes,next:{
                    if let item = nextVolume {
                        cloud.rememberReading(item,siblings:volumes)
                        current = item
                    }
                },hasNext:nextVolume != nil,onClose:onClose)
                    .id(active.id)
            }
        }
        .toolbar {
            if let onClose, loading || loadedID != active.id || !failure.isEmpty || pages.isEmpty {
                ToolbarItem(placement:.topBarLeading) { Button("本棚に戻る",action:onClose) }
            }
        }
        .task(id:active.id) { await load() }
    }
    func load() async {
        let entry = active
        guard let id = entry.folderid else { return }
        loading = true; failure = ""
        do {
            let result = try await cloud.list(id).filter { $0.image && $0.fileid != nil }
            try Task.checkCancellation()
            guard active.id == entry.id else { return }
            pages = result
        } catch is CancellationError { return }
        catch {
            guard !Task.isCancelled, active.id == entry.id else { return }
            failure = error.localizedDescription
        }
        loadedID = entry.id; loading = false
    }
}

// UIKit recognizers report the real pinch centroid and enforce single-finger pan.
struct ReaderTouchSurface: UIViewRepresentable {
    var onPan: (UIGestureRecognizer.State,CGPoint,CGPoint)->Void
    var onPinch: (UIGestureRecognizer.State,CGFloat,CGPoint)->Void
    var onTap: (CGPoint,Bool)->Void
    func makeCoordinator() -> Coordinator { Coordinator(self) }
    func makeUIView(context:Context) -> UIView {
        let view = UIView()
        view.backgroundColor = .clear
        view.isMultipleTouchEnabled = true
        let c = context.coordinator
        let pan = UIPanGestureRecognizer(target:c,action:#selector(Coordinator.pan(_:)))
        pan.maximumNumberOfTouches = 1
        let pinch = UIPinchGestureRecognizer(target:c,action:#selector(Coordinator.pinch(_:)))
        let single = UITapGestureRecognizer(target:c,action:#selector(Coordinator.single(_:)))
        let double = UITapGestureRecognizer(target:c,action:#selector(Coordinator.doubleTap(_:)))
        double.numberOfTapsRequired = 2
        single.require(toFail:double)
        for recognizer in [pan,pinch,single,double] as [UIGestureRecognizer] {
            recognizer.delegate = c
            view.addGestureRecognizer(recognizer)
        }
        return view
    }
    func updateUIView(_ view:UIView,context:Context) { context.coordinator.parent = self }
    final class Coordinator:NSObject,UIGestureRecognizerDelegate {
        var parent: ReaderTouchSurface
        init(_ parent:ReaderTouchSurface) { self.parent = parent }
        @objc func pan(_ g:UIPanGestureRecognizer) { parent.onPan(g.state,g.translation(in:g.view),g.velocity(in:g.view)) }
        @objc func pinch(_ g:UIPinchGestureRecognizer) { parent.onPinch(g.state,g.scale,g.location(in:g.view)) }
        @objc func single(_ g:UITapGestureRecognizer) { parent.onTap(g.location(in:g.view),false) }
        @objc func doubleTap(_ g:UITapGestureRecognizer) { parent.onTap(g.location(in:g.view),true) }
        func gestureRecognizer(_ gestureRecognizer:UIGestureRecognizer,shouldRecognizeSimultaneouslyWith other:UIGestureRecognizer)->Bool {
            (gestureRecognizer is UIPanGestureRecognizer && other is UIPinchGestureRecognizer) ||
            (other is UIPanGestureRecognizer && gestureRecognizer is UIPinchGestureRecognizer)
        }
    }
}

struct Reader: View {
    @EnvironmentObject var cloud: Cloud
    let volume:Entry; let pages:[Entry]; let siblings:[Entry]
    let next:()->Void; let hasNext:Bool
    var onClose:(()->Void)? = nil
    @AppStorage("rightToLeft") var rtl = true
    @AppStorage("spread") var spread = false
    @Environment(\.dismiss) var dismiss
    @State private var page = 0
    @State private var ready = false
    @State private var controls = false
    @State private var zoom:CGFloat = 1
    @State private var offset:CGSize = .zero
    @State private var panStart:CGSize = .zero
    @State private var pinchStart:CGPoint = .zero
    @State private var pinchOffset:CGSize = .zero
    @State private var pinchZoom:CGFloat = 1
    @State private var pinching = false
    @State private var panning = false
    @State private var strip:CGFloat = 0
    @State private var settling = false
    @State private var transitionID = UUID()
    @State private var pendingPage: Int?
    @State private var showNext = false
    @State private var imageSizes:[String:CGSize] = [:]
    @State private var retry = 0

    var body: some View {
        GeometryReader { g in
            let viewport = g.size
            let landscape = spread && viewport.width > viewport.height
            let current = groupStart(page,landscape:landscape)
            let bounds = imageBounds(displayed(current,landscape:landscape),in:viewport)
            ZStack {
                Color.black.ignoresSafeArea()
                if ready {
                    ZStack {
                        ForEach(neighbors(current,landscape:landscape),id:\.self) { index in
                            let active = index == current
                            let images = displayed(index,landscape:landscape)
                            let slot:CGFloat = active ? 0 : (index > current ? forwardSign : -forwardSign)
                            HStack(spacing:0) {
                                ForEach(images) { entry in
                                    PageImage(entry:entry,retry:retry)
                                        .frame(width:viewport.width/CGFloat(images.count),height:viewport.height)
                                }
                            }
                            .frame(width:viewport.width,height:viewport.height)
                            .scaleEffect(active ? zoom : 1)
                            .offset(active ? limited(offset,zoom:zoom,viewport:viewport,bounds:bounds) : .zero)
                            .frame(width:viewport.width,height:viewport.height)
                            .clipped()
                            .offset(x:slot*viewport.width + strip)
                        }
                    }
                    .frame(width:viewport.width,height:viewport.height)
                    .clipped()
                    .onPreferenceChange(PageSizeKey.self) { imageSizes.merge($0,uniquingKeysWith:{ _,new in new }) }

                    ReaderTouchSurface(
                        onPan:{ state,translation,velocity in
                            pan(state,translation:translation,velocity:velocity,viewport:viewport,bounds:bounds,current:current,landscape:landscape)
                        },
                        onPinch:{ state,scale,point in
                            pinch(state,scale:scale,point:point,viewport:viewport,bounds:bounds)
                        },
                        onTap:{ point,double in
                            guard !settling else { return }
                            if double { doubleZoom(point,viewport:viewport,bounds:bounds,images:displayed(current,landscape:landscape)) }
                            else { controls.toggle() }
                        }
                    )
                    .frame(width:viewport.width,height:viewport.height)
                    .accessibilityLabel("漫画ページ")
                    .accessibilityHint("左右にスワイプしてページを移動")
                }
                if viewport.width > viewport.height && !controls {
                    VStack {
                        HStack {
                            Spacer()
                            readerClock.padding(.horizontal,9).padding(.vertical,5)
                                .background(.black.opacity(0.65),in:Capsule())
                        }.padding(8)
                        Spacer()
                    }.allowsHitTesting(false)
                }
                if controls {
                    VStack {
                        HStack {
                            Button { closeReader() } label:{ Image(systemName:"chevron.left") }
                            Spacer(); Text(volume.name).lineLimit(1); Spacer()
                            if viewport.width > viewport.height { readerClock }
                            Menu {
                                Toggle("右開き",isOn:$rtl)
                                Toggle("横画面で見開き",isOn:$spread)
                                Button("画像を再読み込み") { retry += 1 }
                            } label:{ Image(systemName:"gearshape") }
                        }.padding().background(.ultraThinMaterial)
                        Spacer()
                        VStack {
                            Text("\(page+1) / \(pages.count)")
                            if pages.count > 1 {
                                // Explicit numeric reversal, independent of device language.
                                Slider(value:Binding(get:{
                                    Double(rtl ? pages.count-1-page : page)
                                },set:{ value in
                                    let target = rtl ? pages.count-1-Int(value.rounded()) : Int(value.rounded())
                                    cancelTransition()
                                    setPage(target)
                                }),in:0...Double(pages.count-1),step:1)
                                .environment(\.layoutDirection,.leftToRight)
                                .accessibilityLabel("ページ位置")
                                .accessibilityValue("\(page+1) / \(pages.count)")
                            }
                            if hasNext { Button("次の巻へ") { showNext=true } }
                        }.padding().background(.ultraThinMaterial)
                    }
                }
            }
            .onChange(of:viewport) { _,_ in cancelTransition() }
            .onChange(of:spread) { _,_ in cancelTransition() }
            .onChange(of:rtl) { _,_ in cancelTransition() }
        }
        .toolbar(.hidden,for:.navigationBar)
        .statusBarHidden(false)
        .persistentSystemOverlays(.visible)
        .onAppear {
            page = min(max(0,cloud.progress(volume.folderid!)),pages.count-1)
            cloud.rememberReading(volume,siblings:siblings)
            ready = true
        }
        .alert("次の巻へ進みますか？",isPresented:$showNext) {
            Button("次の巻") { next() }
            Button("キャンセル",role:.cancel) {}
        }
    }

    // iPhones can suppress the native status bar in landscape.
    private var readerClock: some View {
        TimelineView(.everyMinute) { context in
            Text(context.date,style:.time).font(.caption.monospacedDigit())
                .foregroundStyle(.white)
        }
    }

    // Next page enters from the left in right-to-left manga.
    private var forwardSign:CGFloat { rtl ? -1 : 1 }
    private func groupStart(_ index:Int,landscape:Bool)->Int {
        landscape && index > 0 ? 1 + ((index-1)/2)*2 : index
    }
    private func groupEnd(_ index:Int,landscape:Bool)->Int {
        min(pages.count,index + (landscape && index > 0 ? 2 : 1))
    }
    private func neighbor(_ index:Int,direction:Int,landscape:Bool)->Int? {
        let target = direction > 0 ? groupEnd(index,landscape:landscape) : groupStart(max(0,index-1),landscape:landscape)
        return target >= 0 && target < pages.count && target != index ? target : nil
    }
    private func neighbors(_ index:Int,landscape:Bool)->[Int] {
        [neighbor(index,direction:-1,landscape:landscape),Optional(index),neighbor(index,direction:1,landscape:landscape)].compactMap { $0 }
    }
    private func displayed(_ index:Int,landscape:Bool)->[Entry] {
        let list = Array(pages[index..<groupEnd(index,landscape:landscape)])
        return rtl ? Array(list.reversed()) : list
    }
    private func closeReader() {
        cloud.finishReading()
        if let onClose { onClose() } else { dismiss() }
    }
    private func setPage(_ index:Int) {
        page = min(pages.count-1,max(0,index))
        cloud.save(volume.folderid!,page)
    }
    private func resetZoom() {
        zoom = 1; offset = .zero; panStart = .zero
        pinching = false; panning = false
    }
    private func cancelTransition() {
        transitionID = UUID(); settling = false; strip = 0
        if let pendingPage { setPage(pendingPage) }
        pendingPage = nil
        resetZoom()
    }
    private func snapBack() {
        withAnimation(.easeOut(duration:0.18)) { strip = 0 }
    }
    private func pan(_ state:UIGestureRecognizer.State,translation:CGPoint,velocity:CGPoint,viewport:CGSize,bounds:CGRect,current:Int,landscape:Bool) {
        guard !settling, !pinching else { return }
        switch state {
        case .began:
            panning = true
            panStart = limited(offset,zoom:zoom,viewport:viewport,bounds:bounds)
            strip = 0
        case .changed,.ended:
            guard panning else { return }
            let proposed = CGSize(width:panStart.width+translation.x,height:panStart.height+translation.y)
            let clamped = limited(proposed,zoom:zoom,viewport:viewport,bounds:bounds)
            offset = clamped
            // First pan the enlarged image. Only horizontal movement beyond its
            // edge moves the page strip, so reading a zoomed page stays natural.
            let overflow = proposed.width-clamped.width
            let horizontal = abs(translation.x) > abs(translation.y)
            let direction = overflow*forwardSign < 0 ? 1 : -1
            let exists = neighbor(current,direction:direction,landscape:landscape) != nil
            strip = horizontal ? min(viewport.width,max(-viewport.width,overflow*(exists ? 1 : 0.25))) : 0
            if state == .ended {
                panning = false
                let threshold = max(36,min(90,viewport.width*0.18))
                let fast = abs(overflow) > 18 && abs(velocity.x) > 550 && velocity.x*overflow > 0
                if horizontal && (abs(overflow) > threshold || fast) {
                    if let target = neighbor(current,direction:direction,landscape:landscape) {
                        slide(to:target,direction:direction,width:viewport.width)
                    } else {
                        snapBack()
                        if direction == 1 && hasNext { showNext = true }
                    }
                } else { snapBack() }
            }
        case .cancelled,.failed:
            panning = false; snapBack()
        default: break
        }
    }
    private func slide(to target:Int,direction:Int,width:CGFloat) {
        settling = true
        let token = UUID()
        transitionID = token
        pendingPage = target
        cloud.save(volume.folderid!,target)
        withAnimation(.easeOut(duration:0.23),completionCriteria:.logicallyComplete) {
            strip = -CGFloat(direction)*forwardSign*width
        } completion: {
            guard transitionID == token else { return }
            var transaction = Transaction(animation:nil)
            transaction.disablesAnimations = true
            withTransaction(transaction) {
                setPage(target)
                pendingPage = nil
                strip = 0
                resetZoom()
                settling = false
            }
        }
    }

    private func pinch(_ state:UIGestureRecognizer.State,scale:CGFloat,point:CGPoint,viewport:CGSize,bounds:CGRect) {
        guard !settling else { return }
        let anchor = CGPoint(x:point.x-viewport.width/2,y:point.y-viewport.height/2)
        switch state {
        case .began:
            panning = false; pinching = true; strip = 0
            pinchStart = anchor
            pinchOffset = limited(offset,zoom:zoom,viewport:viewport,bounds:bounds)
            pinchZoom = zoom
        case .changed:
            guard pinching else { return }
            let newZoom = min(5,max(1,pinchZoom*scale))
            let ratio = newZoom/pinchZoom
            let proposed = CGSize(
                width:anchor.x-(pinchStart.x-pinchOffset.width)*ratio,
                height:anchor.y-(pinchStart.y-pinchOffset.height)*ratio)
            zoom = newZoom
            offset = limited(proposed,zoom:zoom,viewport:viewport,bounds:bounds)
        case .ended,.cancelled,.failed:
            pinching = false; panning = false
            if zoom <= 1.001 { resetZoom() }
        default: break
        }
    }

    private func doubleZoom(_ point:CGPoint,viewport:CGSize,bounds:CGRect,images:[Entry]) {
        if zoom > 1.01 {
            withAnimation(.easeOut(duration:0.2)) { resetZoom() }
            return
        }
        let relativeX = point.x-viewport.width/2
        let relativeY = point.y-viewport.height/2
        var focusX = relativeX
        var target:CGFloat = 2.2
        if images.count == 2 {
            let cell = viewport.width/2
            let i = point.x < cell ? 0 : 1
            let original = imageSizes[images[i].id] ?? CGSize(width:cell,height:viewport.height)
            let fit = min(cell/max(1,original.width),viewport.height/max(1,original.height))
            target = viewport.width/max(1,original.width*fit)
            focusX = (CGFloat(i)+0.5)*cell-viewport.width/2
        } else if let entry = images.first, let size = imageSizes[entry.id], size.width > size.height*1.15 {
            // A wide single file is treated as a scanned two-page spread.
            // Fit just the tapped half of the actual image to the screen width.
            target = viewport.width/max(1,bounds.width/2)
            focusX = bounds.midX + (relativeX < bounds.midX ? -1 : 1)*bounds.width/4
        }
        target = min(5,max(1.1,target))
        withAnimation(.easeOut(duration:0.2)) {
            zoom = target
            offset = limited(CGSize(width:-focusX*target,height:-relativeY*target),zoom:zoom,viewport:viewport,bounds:bounds)
        }
    }

    private func imageBounds(_ displayed:[Entry],in viewport:CGSize)->CGRect {
        let cell = viewport.width/CGFloat(displayed.count)
        var result = CGRect.null
        for (index,entry) in displayed.enumerated() {
            let original = imageSizes[entry.id] ?? CGSize(width:cell,height:viewport.height)
            guard original.width > 0, original.height > 0 else { continue }
            let fit = min(cell/original.width,viewport.height/original.height)
            let w = original.width*fit, h = original.height*fit
            let x = (CGFloat(index)+0.5)*cell-viewport.width/2
            result = result.union(CGRect(x:x-w/2,y:-h/2,width:w,height:h))
        }
        return result.isNull ? CGRect(x:-viewport.width/2,y:-viewport.height/2,width:viewport.width,height:viewport.height) : result
    }
    private func limited(_ proposed:CGSize,zoom:CGFloat,viewport:CGSize,bounds:CGRect)->CGSize {
        guard zoom > 1 else { return .zero }
        func axis(_ value:CGFloat,_ lo:CGFloat,_ hi:CGFloat,_ length:CGFloat)->CGFloat {
            let lower = length/2-hi*zoom, upper = -length/2-lo*zoom
            return lower <= upper ? min(upper,max(lower,value)) : -(lo+hi)*zoom/2
        }
        return CGSize(width:axis(proposed.width,bounds.minX,bounds.maxX,viewport.width),height:axis(proposed.height,bounds.minY,bounds.maxY,viewport.height))
    }
}

struct PageSizeKey: PreferenceKey {
    static var defaultValue:[String:CGSize] = [:]
    static func reduce(value:inout [String:CGSize],nextValue:()->[String:CGSize]) { value.merge(nextValue(),uniquingKeysWith:{ _,new in new }) }
}
struct PageImage: View {
    @EnvironmentObject var cloud: Cloud
    let entry:Entry
    var retry = 0
    @State private var image:UIImage?
    @State private var failure = ""
    var body: some View {
        GeometryReader { g in
            ZStack {
                Color.black
                if let image {
                    Image(uiImage:image).resizable().scaledToFit()
                        .preference(key:PageSizeKey.self,value:[entry.id:image.size])
                } else if !failure.isEmpty {
                    VStack(spacing:8) {
                        Text(failure).font(.caption)
                        Text("タップ → 設定 → 画像を再読み込み").font(.caption2).foregroundStyle(.secondary)
                    }.padding()
                } else { ProgressView() }
            }.frame(width:g.size.width,height:g.size.height)
        }
        .task(id:"\(entry.id)-\(retry)") {
            image = nil; failure = ""
            do {
                guard let id = entry.fileid else { return }
                let im = try await cloud.picture(id)
                try Task.checkCancellation()
                image = im
            } catch is CancellationError {} catch {
                if !Task.isCancelled { failure = error.localizedDescription }
            }
        }
    }
}
