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
    var body: some View {
        NavigationStack {
            Group {
                if cloud.credential == nil {
                    VStack(spacing:20) { Image(systemName:"books.vertical.fill").font(.system(size:64)); Text("Manga Cloud").font(.largeTitle.bold()); TextField("pCloud App key",text:$key).textFieldStyle(.roundedBorder).autocorrectionDisabled().textInputAutocapitalization(.never); Button("pCloudにログイン") { cloud.login(key.trimmingCharacters(in:.whitespacesAndNewlines)) }.buttonStyle(.borderedProminent).disabled(key.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty); Text("初回のみ pCloud の My Apps で App key を作成します。").font(.footnote).foregroundStyle(.secondary) }.padding(30)
                } else if let root = cloud.root, !choosing {
                    Shelf(folder:root,title:"本棚",listOnly:true).id(root).toolbar { ToolbarItem(placement:.topBarTrailing) { Menu { Button("漫画フォルダを変更") { choosing = true }; Button("ログアウト",role:.destructive) { cloud.logout() } } label:{ Image(systemName:"gearshape") } } }
                } else { FolderPicker(id:0,name:"pCloud") { id,name in cloud.select(id,name); choosing = false } }
            }
        }.alert("エラー",isPresented:Binding(get:{ !cloud.error.isEmpty },set:{ if !$0 { cloud.error = "" } })) { Button("OK") { cloud.error = "" } } message:{ Text(cloud.error) }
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
    @State private var current:Entry?; @State private var pages:[Entry] = []; @State private var failure = ""; @State private var loading = true
    var active:Entry { current ?? initial }
    var body: some View { Group { if loading { ProgressView("読み込み中") } else if !failure.isEmpty { VStack { Text(failure); Button("再試行") { Task { await load() } } } } else if pages.isEmpty { ContentUnavailableView("画像がありません",systemImage:"photo") } else { Reader(volume:active,pages:pages,next: { if let i = volumes.firstIndex(of:active), i+1 < volumes.count { current = volumes[i+1] } }, hasNext: volumes.last != active).id(active.id) } }.task(id:active.id) { await load() } }
    func load() async { loading = true; failure = ""; defer { loading = false }; do { pages = try await cloud.list(active.folderid!).filter { $0.image && $0.fileid != nil } } catch { failure = error.localizedDescription } }
}
struct Reader: View {
    @EnvironmentObject var cloud: Cloud
    let volume:Entry; let pages:[Entry]; let next:()->Void; let hasNext:Bool
    @AppStorage("rightToLeft") var rtl = true
    @AppStorage("spread") var spread = false
    @State private var page = 0; @State private var ready = false; @State private var controls = false; @State private var zoom:CGFloat = 1; @State private var baseZoom:CGFloat = 1; @State private var offset:CGSize = .zero; @State private var baseOffset:CGSize = .zero; @State private var showNext = false
    @Environment(\.dismiss) var dismiss
    @State private var imageSizes: [String: CGSize] = [:]
    var body: some View {
        GeometryReader { g in
            let dual = spread && g.size.width > g.size.height && page > 0 && page+1 < pages.count
            ZStack {
                Color.black.ignoresSafeArea()
                let displayed = dual ? (rtl ? [pages[page+1],pages[page]] : [pages[page],pages[page+1]]) : [pages[page]]
                let bounds = imageBounds(displayed, in:g.size)
                HStack(spacing:0) {
                    ForEach(displayed) { entry in PageImage(entry:entry).frame(width:g.size.width / CGFloat(displayed.count),height:g.size.height) }
                }.frame(width:g.size.width,height:g.size.height)
                    .scaleEffect(zoom)
                    .offset(limited(offset,zoom:zoom,viewport:g.size,bounds:bounds))
                    .frame(width:g.size.width,height:g.size.height).clipped().contentShape(Rectangle())
                    .onPreferenceChange(PageSizeKey.self) { imageSizes = $0 }
                    .gesture(MagnificationGesture().onChanged { value in
                        zoom = min(5,max(1,baseZoom*value))
                        offset = limited(offset,zoom:zoom,viewport:g.size,bounds:bounds)
                    }.onEnded { _ in
                        baseZoom = zoom
                        if zoom == 1 { resetZoom() } else { offset = limited(offset,zoom:zoom,viewport:g.size,bounds:bounds); baseOffset = offset }
                    })
                    .simultaneousGesture(DragGesture(minimumDistance:10).onChanged { v in
                        if zoom > 1 { let start = limited(baseOffset,zoom:zoom,viewport:g.size,bounds:bounds); offset = limited(CGSize(width:start.width+v.translation.width,height:start.height+v.translation.height),zoom:zoom,viewport:g.size,bounds:bounds) }
                    }.onEnded { v in
                        if zoom > 1 { baseOffset = limited(offset,zoom:zoom,viewport:g.size,bounds:bounds); offset = baseOffset; return }
                        guard abs(v.translation.width) > abs(v.translation.height),abs(v.translation.width)>40 else { return }
                        move((v.translation.width > 0) == rtl ? 1 : -1,dual:dual,landscape:spread && g.size.width > g.size.height)
                    })
                    .simultaneousGesture(SpatialTapGesture(count:2).exclusively(before: SpatialTapGesture()).onEnded { result in
                        switch result {
                        case .first(let tap):
                            if zoom > 1 { resetZoom() } else {
                                zoom = 1.6; baseZoom = zoom
                                offset = limited(CGSize(width:(g.size.width/2-tap.location.x)*(zoom-1),height:(g.size.height/2-tap.location.y)*(zoom-1)),zoom:zoom,viewport:g.size,bounds:bounds)
                                baseOffset = offset
                            }
                        case .second(let v):
                            if zoom > 1 { controls.toggle() }
                            else if v.location.x < g.size.width*0.25 { move(rtl ? 1 : -1,dual:dual,landscape:spread && g.size.width > g.size.height) }
                            else if v.location.x > g.size.width*0.75 { move(rtl ? -1 : 1,dual:dual,landscape:spread && g.size.width > g.size.height) }
                            else { controls.toggle() }
                        }
                    })
                    .onChange(of:g.size) { _,_ in resetZoom() }
                    .onChange(of:spread) { _,_ in resetZoom() }
                    .onChange(of:rtl) { _,_ in resetZoom() }
                if controls { VStack { HStack { Button { dismiss() } label:{ Image(systemName:"chevron.left") }; Spacer(); Text(volume.name).lineLimit(1); Spacer(); Menu { Toggle("右開き",isOn:$rtl); Toggle("横画面で見開き",isOn:$spread) } label:{ Image(systemName:"gearshape") } }.padding().background(.ultraThinMaterial); Spacer(); VStack { Text("\(page+1) / \(pages.count)"); if pages.count > 1 { Slider(value:Binding(get:{Double(page)},set:{page=Int($0);resetZoom()}),in:0...Double(pages.count-1),step:1) }; if hasNext { Button("次の巻へ") { showNext=true } } }.padding().background(.ultraThinMaterial) } }
            }.contentShape(Rectangle())
        }.toolbar(.hidden,for:.navigationBar).statusBarHidden(!controls).persistentSystemOverlays(controls ? .visible : .hidden)
        .onAppear { page = min(max(0,cloud.progress(volume.folderid!)),pages.count-1); ready = true }
        .onChange(of:page) { _,n in if ready { cloud.save(volume.folderid!,n) } }
        .task(id:page) { let start=page+1; if start<pages.count { for i in start..<min(pages.count,start+4) { if Task.isCancelled { break }; if let id=pages[i].fileid { _ = try? await cloud.picture(id) } } } }
        .alert("次の巻へ進みますか？",isPresented:$showNext) { Button("次の巻") { next() }; Button("キャンセル",role:.cancel) {} }
    }
    // Bounds of the actual aspect-fitted images, relative to viewport center.
    func imageBounds(_ displayed:[Entry],in viewport:CGSize) -> CGRect {
        let cell = viewport.width / CGFloat(displayed.count)
        var result = CGRect.null
        for (index,entry) in displayed.enumerated() {
            let original = imageSizes[entry.id] ?? CGSize(width:cell,height:viewport.height)
            guard original.width > 0, original.height > 0 else { continue }
            let fit = min(cell/original.width,viewport.height/original.height)
            let w = original.width*fit, h = original.height*fit
            let x = (CGFloat(index)+0.5)*cell - viewport.width/2
            result = result.union(CGRect(x:x-w/2,y:-h/2,width:w,height:h))
        }
        return result.isNull ? CGRect(x:-viewport.width/2,y:-viewport.height/2,width:viewport.width,height:viewport.height) : result
    }
    func limited(_ proposed:CGSize,zoom:CGFloat,viewport:CGSize,bounds:CGRect) -> CGSize {
        guard zoom > 1 else { return .zero }
        func axis(_ value:CGFloat,_ lo:CGFloat,_ hi:CGFloat,_ length:CGFloat) -> CGFloat {
            let lower = length/2-hi*zoom, upper = -length/2-lo*zoom
            // If the image is smaller than the viewport on this axis, center it.
            return lower <= upper ? min(upper,max(lower,value)) : -(lo+hi)*zoom/2
        }
        return CGSize(width:axis(proposed.width,bounds.minX,bounds.maxX,viewport.width),height:axis(proposed.height,bounds.minY,bounds.maxY,viewport.height))
    }
    func resetZoom() { zoom=1; baseZoom=1; offset = .zero; baseOffset = .zero }
    func move(_ direction:Int,dual:Bool,landscape:Bool) { let step = direction < 0 && landscape && page > 1 ? 2 : (dual ? 2 : 1); let target = page + direction*step; if target >= pages.count { if hasNext { showNext=true }; return }; page=max(0,target); resetZoom() }
}
struct PageSizeKey: PreferenceKey {
    static var defaultValue: [String: CGSize] = [:]
    static func reduce(value: inout [String: CGSize], nextValue: () -> [String: CGSize]) { value.merge(nextValue(),uniquingKeysWith:{ _,new in new }) }
}
struct PageImage: View {
    @EnvironmentObject var cloud: Cloud
    let entry:Entry
    @State private var image:UIImage?; @State private var failure=""; @State private var attempt=0
    var body: some View { GeometryReader { g in ZStack { Color.black; if let image { Image(uiImage:image).resizable().scaledToFit().preference(key:PageSizeKey.self,value:[entry.id:image.size]) } else if !failure.isEmpty { VStack { Text(failure).font(.caption); Button("再読み込み") { attempt += 1 } } } else { ProgressView() } }.frame(width:g.size.width,height:g.size.height) }.task(id:"\(entry.id)-\(attempt)") { image=nil; failure=""; do { let im=try await cloud.picture(entry.fileid!); try Task.checkCancellation(); image=im } catch is CancellationError {} catch { failure=error.localizedDescription } } }
}
