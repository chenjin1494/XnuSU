// SPDX-License-Identifier: MIT
import SwiftUI
import UIKit

enum ManagerStyle {
    static let accent = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.26, green: 0.88, blue: 0.79, alpha: 1)
            : UIColor(red: 0.00, green: 0.43, blue: 0.44, alpha: 1)
    })
    static let canvas = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.04, green: 0.07, blue: 0.10, alpha: 1)
            : UIColor(red: 0.94, green: 0.96, blue: 0.97, alpha: 1)
    })
    static let surface = Color(uiColor: .secondarySystemGroupedBackground)
    static let navy = Color(red: 0.01, green: 0.09, blue: 0.16)
    static let mint = Color(red: 0.48, green: 1, blue: 0.85)
    static let maxWidth: CGFloat = 1080
}

extension View {
    func managerCard(inset: CGFloat = 18) -> some View {
        let shape = RoundedRectangle(cornerRadius: 20, style: .continuous)
        return self
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(inset)
            // Keep the shadow on the background shape so SwiftUI does not rasterize card text/buttons offscreen.
            .background {
                shape
                    .fill(ManagerStyle.surface)
                    .shadow(color: ManagerStyle.navy.opacity(0.045), radius: 8, y: 3)
            }
            .overlay {
                shape.strokeBorder(.primary.opacity(0.055))
            }
    }

    func managerList() -> some View {
        self.listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(ManagerStyle.canvas)
            .listSectionSpacing(18)
    }

    func consoleText() -> some View {
        self.font(.callout.monospaced())
            .foregroundStyle(Color.white.opacity(0.92))
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(ManagerStyle.navy, in: RoundedRectangle(cornerRadius: 14))
    }
}

struct ManagerMark: View {
    var size: CGFloat = 60

    private static let bundledIcon: UIImage? = {
        let candidates = [
            ("AppIcon76x76@2x~ipad", "png"),
            ("AppIcon76x76~ipad", "png"),
            ("AppIcon76x76", "png"),
        ]
        for (name, ext) in candidates {
            if let path = Bundle.main.path(forResource: name, ofType: ext),
               let image = UIImage(contentsOfFile: path) {
                return image
            }
        }
        return nil
    }()

    var body: some View {
        Group {
            if let icon = Self.bundledIcon {
                Image(uiImage: icon)
                    .resizable()
                    .interpolation(.high)
            } else {
                Image("AppIcon76x76")
                    .resizable()
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.23, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: size * 0.23, style: .continuous)
            .strokeBorder(.white.opacity(0.16)))
        .accessibilityHidden(true)
    }
}

struct SymbolTile: View {
    let symbol: String
    var color: Color = ManagerStyle.accent
    var size: CGFloat = 36

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: size * 0.48, weight: .semibold))
            .foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.11), in: RoundedRectangle(cornerRadius: size * 0.31))
            .accessibilityHidden(true)
    }
}

struct PanelTitle: View {
    let title: String
    let symbol: String
    var color: Color = ManagerStyle.accent

    var body: some View {
        HStack(spacing: 10) {
            SymbolTile(symbol: symbol, color: color, size: 32)
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
        }
    }
}

struct Tag: View {
    let text: String
    var color: Color = ManagerStyle.accent

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(color.opacity(0.11), in: Capsule())
    }
}

// Keep groups of actions together and wrap at the intrinsic width of each label.
struct FlowRow: Layout {
    var spacing: CGFloat = 8

    private func arrange(_ subviews: Subviews, width: CGFloat) -> ([CGRect], CGFloat) {
        var x: CGFloat = 0, y: CGFloat = 0, height: CGFloat = 0
        var frames: [CGRect] = []
        for view in subviews {
            let size = view.sizeThatFits(.init(width: width, height: nil))
            if x > 0 && x + size.width > width {
                x = 0
                y += height + spacing
                height = 0
            }
            frames.append(CGRect(origin: CGPoint(x: x, y: y), size: size))
            x += size.width + spacing
            height = max(height, size.height)
        }
        return (frames, y + height)
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width.flatMap { $0.isFinite ? $0 : nil }
        let (frames, height) = arrange(subviews, width: width ?? .greatestFiniteMagnitude)
        return CGSize(width: width ?? frames.map(\.maxX).max() ?? 0, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let (frames, _) = arrange(subviews, width: bounds.width)
        for (view, frame) in zip(subviews, frames) {
            view.place(at: CGPoint(x: bounds.minX + frame.minX, y: bounds.minY + frame.minY),
                       anchor: .topLeading, proposal: ProposedViewSize(frame.size))
        }
    }
}
