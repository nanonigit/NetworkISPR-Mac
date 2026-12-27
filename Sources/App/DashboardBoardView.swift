import SwiftUI
import NetworkISPRCore

private struct BoardGrid: Layout {
    let items: [DashboardBlock]
    let scale: CGFloat
    let gap: CGFloat = 14

    func positions(_ width: CGFloat, _ views: Subviews) -> [CGRect] {
        var frames: [CGRect] = []
        var x: CGFloat = 0, y: CGFloat = 0, bottom: CGFloat = 0
        for (item, view) in zip(items, views) {
            let minimum: CGFloat = item.isMetric ? 175 : (["operating","guide"].contains(item.id) ? 590 : 320)
            let fraction = CGFloat(item.width) / 12
            var w = min(width, max(minimum * scale, (width + gap) * fraction - gap))
            if width < max(760, 620 * scale) { w = width }
            if x + w > width + 0.1 {
                if x > 0 { y = bottom + gap }
                x = 0
            }
            if width - x - w < gap + 175 * scale { w = width - x }
            let size = view.sizeThatFits(.init(width: w, height: nil))
            frames.append(CGRect(x:x, y:y, width:w, height:size.height))
            x += w + gap
            bottom = max(bottom, y + size.height)
        }
        return frames
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? 900
        return CGSize(width:width, height:positions(width,subviews).map(\.maxY).max() ?? 0)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for (view, rect) in zip(subviews, positions(bounds.width, subviews)) {
            view.place(at: CGPoint(x:bounds.minX+rect.minX,y:bounds.minY+rect.minY), proposal:.init(rect.size))
        }
    }
}

private struct BoardFrames: PreferenceKey {
    static let defaultValue: [String:CGRect] = [:]
    static func reduce(value: inout [String:CGRect], nextValue: () -> [String:CGRect]) {
        value.merge(nextValue(), uniquingKeysWith: { _,new in new })
    }
}

struct DashboardBoardView<Content: View>: View {
    let monitor: Bool
    let sample: () async -> Void
    let mode: UIComplexityMode
    let scale: CGFloat
    let ja: Bool
    let title: (String) -> String
    @ViewBuilder let card: (String) -> Content
    @State private var board: DashboardBoard
    @State private var undo: [DashboardBoard] = []
    @State private var redo: [DashboardBoard] = []
    @State private var names: [String]
    @State private var naming = false
    @State private var draft = ""
    @State private var editing = false
    @State private var reset = false
    @State private var optionsID: String?
    @State private var hoveredMetric: String?
    @State private var hover: String?
    @State private var drag: String?
    @State private var target: String?
    @State private var after = false
    @State private var cancelled = false
    @State private var frames: [String:CGRect] = [:]
    @State private var pointer: CGPoint?
    @FocusState private var focused: String?
    @GestureState private var moving = false
    private var visible: [DashboardBlock] { board.blocks.filter { !$0.hidden } }

    init(monitor: Bool, sample: @escaping () async -> Void, mode: UIComplexityMode, scale: CGFloat, ja: Bool, title: @escaping (String)->String,
         @ViewBuilder card: @escaping (String)->Content) {
        self.monitor = monitor
        self.sample = sample
        self.mode = mode
        self.scale = scale
        self.ja = ja
        self.title = title
        self.card = card
        _names = State(initialValue: UIPreferences().boardNames(mode))
        _board = State(initialValue: UIPreferences().board(mode))
    }

    private func t(_ j:String,_ e:String) -> String { ja ? j : e }
    private func save(_ next: DashboardBoard) {
        withAnimation(.snappy) { board = next }
        UIPreferences().saveBoard(next, mode:mode)
    }
    private func change(_ update: (inout DashboardBoard)->Void) {
        guard !board.locked else { return }
        var next = board
        update(&next)
        guard next != board else { return }
        undo = Array((undo + [board]).suffix(30))
        redo = []
        save(next)
    }
    private func edit(_ id:String,_ update:(inout DashboardBlock)->Void) {
        change { next in
            if let i = next.blocks.firstIndex(where: { $0.id == id }) { update(&next.blocks[i]) }
        }
    }
    private func shift(_ id:String,_ delta:Int) {
        let list = visible
        guard let i = list.firstIndex(where: { $0.id == id }) else { return }
        let index = max(0,min(list.count-1,i+delta))
        change { $0.move(id, beside:list[index].id, after:delta>0) }
    }
    private func vertical(_ id:String,down:Bool) {
        guard let rect = frames[id] else { return }
        let candidates = frames.filter { down ? $0.value.minY > rect.maxY : $0.value.maxY < rect.minY }
        func distance(_ r:CGRect)->CGFloat { abs(r.midX-rect.midX) + abs(r.midY-rect.midY) }
        if let match = candidates.min(by:{distance($0.value)<distance($1.value)}) {
            change { $0.move(id, beside:match.key, after:down) }
        }
    }

    var body: some View {
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Button(editing ? t("編集完了","Done") : t("配置を編集","Edit Layout")) { editing.toggle() }
                Menu(t("ブロックを追加","Add block")) {
                    ForEach(board.blocks.filter(\.hidden)) { item in
                        Button(title(item.id)) { edit(item.id) { $0.hidden = false } }
                    }
                }.fixedSize().disabled(board.locked || !board.blocks.contains(where: \.hidden))
                Button {
                    var next = board
                    next.locked.toggle()
                    save(next)
                } label: {
                    Label(board.locked ? t("ロック解除","Unlock") : t("配置をロック","Lock layout"),
                          systemImage:board.locked ? "lock.fill" : "lock.open")
                }
                if editing {
                layoutMenu.disabled(board.locked)
                Group {
                    Button { if let prev = undo.popLast() { redo.append(board); save(prev) } }
                        label: { Label(t("元に戻す","Undo"),systemImage:"arrow.uturn.backward") }.disabled(undo.isEmpty)
                    Button { if let next = redo.popLast() { undo.append(board); save(next) } }
                        label: { Label(t("やり直す","Redo"),systemImage:"arrow.uturn.forward") }.disabled(redo.isEmpty)
                    Button { reset = true } label: { Label(t("初期配置に戻す","Reset layout"),systemImage:"arrow.counterclockwise") }
                }.labelStyle(.iconOnly).disabled(board.locked)
                }
            }.controlSize(.small)
            .alert(t("現在の配置を複製","Save a copy"),isPresented:$naming) {
                TextField(t("名前","Name"),text:$draft)
                Button(t("保存","Save")) {
                    UIPreferences().storeNamedBoard(board,name:cleanName,mode:mode)
                    names = UIPreferences().boardNames(mode)
                }.disabled(cleanName.isEmpty || names.contains(cleanName))
                Button(t("取消","Cancel"),role:.cancel) {}
            }
            .confirmationDialog(t("このモードの配置を初期化しますか？","Reset this mode’s layout?"), isPresented:$reset) {
                Button(t("初期配置に戻す","Reset layout"), role:.destructive) {
                    change { $0 = UIPreferences().defaultBoard(mode) }
                }
            }
            .help(t("⋮⋮ をドラッグ、矢印キーで移動、Escで取消","Drag ⋮⋮ or use arrows. Esc cancels."))
            BoardGrid(items:visible,scale:scale) {
                ForEach(visible) { item in block(item) }
            }
            .task(id: monitor && board.needsLinkReadings) {
                guard monitor && board.needsLinkReadings else { return }
                while !Task.isCancelled {
                    await sample()
                    do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
                }
            }
            .onPreferenceChange(BoardFrames.self) { frames = $0 }
            .onChange(of:board.locked) { clearDrag(); cancelled = false }
            .onChange(of:moving) { if !moving { clearDrag(); cancelled = false } }
            .task(id:drag) {
                guard drag != nil else { return }
                while !Task.isCancelled {
                    if let pointer { locate(pointer); scrollEdge() }
                    do { try await Task.sleep(for:.milliseconds(60)) } catch { return }
                }
            }
        }
    }

    private var cleanName: String { draft.trimmingCharacters(in:.whitespacesAndNewlines) }

    private func groupTitle(_ section: DashboardSectionID) -> String {
        switch section {
        case .topology: t("回線","Network")
        case .kpi: "KPI"
        case .charts: t("グラフ","Charts")
        case .operatingMode: t("動作モード","Operating mode")
        case .operationalPanels: t("解析・稼働","Analysis & health")
        case .devicesAndEvents: t("端末・履歴","Clients & history")
        }
    }

    private var layoutMenu: some View {
        Menu {
            Menu(t("セクション","Sections")) {
                ForEach(DashboardSectionID.allCases) { section in
                    Menu(groupTitle(section)) {
                        let members = Set(DashboardBoard.members(section,charts:DashboardChartID.allCases))
                        Button(t("最上部へ","Move to top")) {
                            change { b in
                                b.blocks = b.blocks.filter { members.contains($0.id) } + b.blocks.filter { !members.contains($0.id) }
                            }
                        }
                        Button(t("最下部へ","Move to bottom")) {
                            change { b in
                                b.blocks = b.blocks.filter { !members.contains($0.id) } + b.blocks.filter { members.contains($0.id) }
                            }
                        }
                        ForEach([false,true],id:\.self) { hidden in
                            Button(hidden ? t("非表示","Hide") : t("すべて表示","Show all")) {
                                change { b in
                                    for i in b.blocks.indices where members.contains(b.blocks[i].id) { b.blocks[i].hidden = hidden }
                                }
                            }
                        }
                    }
                }
            }
            Divider()
            Button(t("標準","Standard")) { reset = true }
            Button(t("通信監視","Network Monitor")) { preset(["chart.speed","topology","services","metric.pps","metric.rate"]) }
            Button(t("通信解析","Traffic Analysis")) { preset(["chart.volume","chart.httpProtocol","chart.errors","chart.httpStatus","chart.topHosts"]) }
            Button(t("端末監視","Device Monitor")) { preset(["devices","connection","chart.clientBytes","chart.hostBytes","evidence"]) }
            Button(t("AI解析","AI Analysis")) { preset(["analysis","evidence","chart.anomalies","chart.tokens","chart.cost"]) }
            Divider()
            Button(t("名前を付けて複製…","Save a copy…")) { draft = ""; naming = true }
            ForEach(names, id:\.self) { name in
                Menu(name) {
                    Button(t("適用","Apply")) {
                        if let stored = UIPreferences().namedBoard(name,mode:mode) { change { $0 = stored } }
                    }
                    Button(t("削除","Delete"),role:.destructive) {
                        UIPreferences().storeNamedBoard(nil,name:name,mode:mode)
                        names.removeAll { $0 == name }
                    }
                }
            }
        } label: {
            Label(t("配置・プリセット","Layouts & presets"),systemImage:"rectangle.3.group")
                .labelStyle(.iconOnly)
        }.fixedSize()
    }

    private func preset(_ ids:[String]) {
        change { b in
            b = UIPreferences().defaultBoard(mode)
            let front = ids.compactMap { id in b.blocks.first { $0.id == id } }
            b.blocks = front + b.blocks.filter { !ids.contains($0.id) }
            for i in front.indices { b.blocks[i].hidden = false }
        }
    }

    private func scrollEdge() {
        guard let window = NSApp.keyWindow, let root = window.contentView,
              let scroll = root.hitTest(window.mouseLocationOutsideOfEventStream)?.enclosingScrollView,
              scroll.documentView?.bounds.height ?? 0 > scroll.bounds.height else { return }
        let point = scroll.convert(window.mouseLocationOutsideOfEventStream,from:nil)
        let edge = scroll.isFlipped ? point.y : scroll.bounds.height - point.y
        let delta:CGFloat = edge < 56 ? -24 : edge > scroll.bounds.height-56 ? 24 : 0
        guard delta != 0 else { return }
        let clip = scroll.contentView
        clip.scroll(to:clip.constrainBoundsRect(clip.bounds.offsetBy(dx:0,dy:delta)).origin)
        scroll.reflectScrolledClipView(clip)
    }

    private func locate(_ point: CGPoint) {
        guard let hit = frames.first(where: { $0.value.insetBy(dx:-7,dy:-7).contains(point) }) else {
            target = nil
            return
        }
        target = hit.key
        after = hit.value.width > 0.8 * (frames.values.map(\.maxX).max() ?? 0)
            ? point.y > hit.value.midY : point.x > hit.value.midX
    }

    private func clearDrag() {
        drag = nil
        pointer = nil
        target = nil
    }

    private func handle(_ id:String) -> some View {
        Text("⋮⋮").font(.system(size:17,weight:.bold)).frame(width:34,height:23)
            .foregroundStyle(editing || hover == id || focused == id ? Color.accentColor : Color.secondary)
            .background(.quaternary.opacity(hover == id ? 1 : 0),in:RoundedRectangle(cornerRadius:5))
            .contentShape(Rectangle()).focusable()
            .focused($focused,equals:id)
            .accessibilityLabel(t("移動 ","Move ") + title(id))
            .help(t("ドラッグまたは矢印キーで移動","Drag or move with arrow keys"))
            .onHover { inside in
                hover = inside ? id : nil
                if inside { NSCursor.openHand.set() } else { NSCursor.arrow.set() }
            }
            .onTapGesture { focused = id }
            .onKeyPress(.escape) { cancelled = true; clearDrag(); return .handled }
            .onKeyPress(.upArrow) { vertical(id,down:false); return .handled }
            .onKeyPress(.downArrow) { vertical(id,down:true); return .handled }
            .onKeyPress(.leftArrow) { shift(id,-1); return .handled }
            .onKeyPress(.rightArrow) { shift(id,1); return .handled }
            .gesture(DragGesture(minimumDistance:4,coordinateSpace:.global)
                .updating($moving) { _, state, _ in state = true }
                .onChanged { value in
                    if !moving && drag == nil { cancelled = false }
                    guard !cancelled else { return }
                    focused = id
                    drag = id
                    pointer = value.location
                    locate(value.location)
                }
                .onEnded { value in
                    defer { clearDrag(); cancelled = false }
                    guard !cancelled, drag == id else { return }
                    locate(value.location)
                    if let target { change { $0.move(id, beside:target, after:after) } }
                })
    }

    private func block(_ item: DashboardBlock) -> some View {
        let id = item.id
        let showControls = optionsID == id || !item.isMetric || editing || hoveredMetric == id || focused == id || drag == id
        return Group {
            if item.collapsed {
                BoardHeader { Text(title(id)).isprFont(.headline).fixedSize(horizontal:false, vertical:true) }
                    .padding(.horizontal, 14).padding(.vertical, 6)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            } else {
                card(id).frame(maxWidth:.infinity,minHeight:CGFloat(item.height),alignment:.topLeading)
                    .overlay(alignment:.bottomTrailing) {
                        if editing && !board.locked {
                            Image(systemName:"arrow.down.right.and.arrow.up.left").padding(6)
                                .background(.regularMaterial,in:Circle())
                                .gesture(DragGesture().onEnded { value in
                                    guard let frame = frames[id] else { return }
                                    let full = (frames.values.map(\.maxX).max() ?? 900) - (frames.values.map(\.minX).min() ?? 0)
                                    let w = (frame.width+value.translation.width)*12/max(1,full)
                                    edit(id) {
                                        $0.width = DashboardBlock.widths.min { abs(CGFloat($0)-w)<abs(CGFloat($1)-w) } ?? 12
                                        $0.height = Int(max(0,min(900,frame.height+value.translation.height)))
                                    }
                                })
                        }
                    }
            }
        }
        .frame(maxWidth:.infinity,alignment:.topLeading)
        .environment(\.boardControls, !board.locked)
        .overlayPreferenceValue(BoardHeaderBounds.self) { anchor in
            if !board.locked, let anchor {
                GeometryReader { geometry in
                    HStack(spacing: 0) {
                        handle(id)
                        Spacer(minLength: 0)
                        BlockOptionsButton(label: t("配置 ", "Layout ") + title(id),
                                           presented: Binding(get: { optionsID == id }, set: { value in
                            if value { optionsID = id }
                            else if optionsID == id { optionsID = nil }
                        })) {
                            options(item)
                        }
                    }
                    .padding(.horizontal, 8)
                    .frame(height: 28)
                    .offset(y: geometry[anchor].midY - 14)
                    .opacity(showControls ? 1 : 0.01)
                }
            }
        }
        .onHover { inside in
            guard item.isMetric else { return }
            if inside { hoveredMetric = id }
            else if hoveredMetric == id { hoveredMetric = nil }
        }
        .background(GeometryReader { geo in
            Color.clear.preference(key:BoardFrames.self,value:[id:geo.frame(in:.global)])
        })
        .overlay { if editing { RoundedRectangle(cornerRadius:10).stroke(.secondary.opacity(0.4),style:StrokeStyle(dash:[4])) .allowsHitTesting(false) } }
        .opacity(drag == id ? 0.42 : 1)
        .overlay(alignment:item.width == 12 ? (after ? .bottom : .top) : (after ? .trailing : .leading)) {
            if target == id && drag != id {
                Capsule().fill(Color.accentColor).frame(width:item.width == 12 ? nil : 4,height:item.width == 12 ? 4 : nil)
            }
        }
        .overlay {
            if !board.locked {
                BlockRightClick { optionsID = id }
            }
        }
    }

    @ViewBuilder private func options(_ item:DashboardBlock) -> some View {
        let id = item.id
        SizeOptions(label: t("幅","Width")) {
            ForEach(DashboardBlock.widths,id:\.self) { width in
                Button("\(width*100/12)%") { edit(id) { $0.width = width } }
            }
        }
        SizeOptions(label: t("最小の高さ","Minimum height")) {
            ForEach([0,180,300,450,600],id:\.self) { height in
                Button(height == 0 ? t("自動","Auto") : "\(height) pt") { edit(id) { $0.height = height } }
            }
        }
        Button(t("標準サイズ","Default size")) { edit(id) { $0.width = $0.standardWidth; $0.height = 0 } }
        Button(item.collapsed ? t("展開","Expand") : t("折りたたみ","Collapse")) { edit(id) { $0.collapsed.toggle() } }
        Button(t("非表示","Hide")) { edit(id) { $0.hidden = true } }
        Divider()
        Button(t("最上部へ","Move to top")) { shift(id,-visible.count) }
        Button(t("前へ","Move earlier")) { shift(id,-1) }
        Button(t("次へ","Move later")) { shift(id,1) }
        Button(t("最下部へ","Move to bottom")) { shift(id,visible.count) }
    }
}

// Keep presentation state local to the stable block. Moving the pointer across
// another row must not replace an expanded size choice during live updates.
private struct BlockOptionsButton<Options: View>: View {
    let label: String
    @Binding var presented: Bool
    @ViewBuilder let options: () -> Options

    var body: some View {
        Button { presented = true } label: {
            Image(systemName: "ellipsis")
                .frame(width: 26, height: 24)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
        .popover(isPresented: $presented, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 3) { options() }
                .buttonStyle(OptionRowStyle { presented = false })
                .frame(width: 205)
                .padding(8)
                .onExitCommand { presented = false }
        }
    }
}

private struct SizeOptions<Choices: View>: View {
    let label: String
    @ViewBuilder let choices: () -> Choices
    @State private var expanded = false

    var body: some View {
        Button { expanded.toggle() } label: {
            HStack {
                Text(label)
                Spacer()
                Image(systemName: expanded ? "chevron.up" : "chevron.down")
            }
        }
        .buttonStyle(OptionRowStyle(close: {}))
        if expanded {
            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 2) {
                choices()
            }.padding(.leading, 8)
        }
    }
}

// Intercept only a secondary click inside this block. Other events go to
// SwiftUI so chart clicks, selection, scrolling and handle drags keep working.
private struct BlockRightClick: NSViewRepresentable {
    let open: () -> Void

    final class Target: NSView {
        var open: (() -> Void)?
        override func hitTest(_ point: NSPoint) -> NSView? {
            guard let event = NSApp.currentEvent,
                  event.type == .rightMouseDown ||
                    (event.type == .leftMouseDown && event.modifierFlags.contains(.control))
            else { return nil }
            return super.hitTest(point)
        }
        override func rightMouseDown(with event: NSEvent) { open?() }
        override func mouseDown(with event: NSEvent) { open?() }
    }

    func makeNSView(context: Context) -> Target { Target() }
    func updateNSView(_ view: Target, context: Context) { view.open = open }
}

private struct OptionRowStyle: PrimitiveButtonStyle {
    let close: () -> Void

    func makeBody(configuration: Configuration) -> some View {
        Button {
            close()
            configuration.trigger()
        } label: {
            configuration.label
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 6).padding(.vertical, 4)
                .contentShape(Rectangle())
        }.buttonStyle(.plain)
    }
}
