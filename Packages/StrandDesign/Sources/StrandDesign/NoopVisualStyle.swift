import SwiftUI

// MARK: - NOOP visual foundation
//
// These tokens describe the visual treatment used by NOOP's existing views. They deliberately
// contain no navigation, state, or domain semantics: screens keep their current hierarchy and data
// bindings, while cards, gauges, typography, and chrome share one maintainable source of truth.

public enum NoopVisualStyle {
    // WHOOP-style surfaces: cool-tinted charcoal canvas, flat #1D2226 cards, hairline borders.
    // (Dark-only look; light values are kept so the dynamic Color provider still resolves.)
    public static let canvas = Color(light: "#F3F4F6", dark: "#0B1013")
    public static let surface = Color(light: "#FFFFFF", dark: "#1D2226")
    public static let surfaceTop = Color(light: "#FFFFFF", dark: "#242A2E")
    public static let surfaceBottom = Color(light: "#F4F5F7", dark: "#1D2226")
    public static let inset = Color(light: "#E8E9ED", dark: "#161B1E")

    public static let border = Color(light: "#D8DAE0", dark: "#2A3034")
    public static let borderHighlight = Color(light: "#FFFFFF", dark: "#38424A")
    public static let divider = Color(light: "#E4E5E9", dark: "#252B2F")

    public static let primaryText = Color(light: "#17181C", dark: "#FFFFFF")
    public static let secondaryText = Color(light: "#555861", dark: "#9BA4A9")
    public static let tertiaryText = Color(light: "#7D808A", dark: "#6B7479")

    public static let mint = Color(light: "#149A78", dark: "#00F0A0")
    public static let mintDeep = Color(light: "#0D765C", dark: "#19EC07")
    public static let mintGlow = Color(light: "#38C99E", dark: "#00F0A0")

    public static let cardRadius: CGFloat = 20
    public static let compactRadius: CGFloat = 16
    public static let pillRadius: CGFloat = 999
    public static let pagePadding: CGFloat = 16
    public static let cardPadding: CGFloat = 18
    public static let itemGap: CGFloat = 14
    public static let sectionGap: CGFloat = 28
}

/// Shared card/panel treatment: a solid surface on iOS, gradient and soft elevation elsewhere.
/// `tint` is intentionally faint so metric identity never turns the whole card into a coloured tile.
public struct NoopPanelSurface: View {
    public var tint: Color?
    public var cornerRadius: CGFloat
    public var elevated: Bool
    public var surfaceOpacity: Double
    #if !os(iOS)
    @Environment(\.colorScheme) private var scheme
    #endif

    public init(
        tint: Color? = nil,
        cornerRadius: CGFloat = NoopVisualStyle.cardRadius,
        elevated: Bool = false,
        surfaceOpacity: Double = 1
    ) {
        self.tint = tint
        self.cornerRadius = cornerRadius
        self.elevated = elevated
        self.surfaceOpacity = surfaceOpacity
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        #if os(iOS)
        // Scrolling stacks contain many panels. Layered translucent gradients and blurred shadows
        // multiply their compositing work, so iOS uses one theme-aware fill and a thin tinted rim.
        // This changes decorative depth only; card geometry and the design-system colors stay the same.
        shape
            .fill(NoopVisualStyle.surface)
            .overlay {
                // WHOOP cards stay flat: a barely-there accent wash when a tint is supplied,
                // plus the one hairline border colour. No glow, no shadow.
                if let tint {
                    shape.fill(
                        LinearGradient(
                            colors: [tint.opacity(0.07), tint.opacity(0.0)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                }
            }
            .overlay(shape.strokeBorder(NoopVisualStyle.border, lineWidth: elevated ? 1.2 : 1))
            .opacity(surfaceOpacity)
        #else
        shape
            .fill(
                LinearGradient(
                    colors: [NoopVisualStyle.surfaceTop, NoopVisualStyle.surfaceBottom],
                    startPoint: .top,
                    endPoint: .bottom
                )
            )
            .overlay {
                if let tint {
                    shape.fill(
                        LinearGradient(
                            colors: [tint.opacity(0.055), tint.opacity(0.012), .clear],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                }
            }
            .overlay(
                shape.strokeBorder(
                    LinearGradient(
                        colors: [NoopVisualStyle.borderHighlight.opacity(0.72), NoopVisualStyle.border.opacity(0.52)],
                        startPoint: .top,
                        endPoint: .bottom
                    ),
                    lineWidth: 0.8
                )
            )
            .shadow(
                color: scheme == .dark ? .black.opacity(elevated ? 0.34 : 0.18) : .black.opacity(0.10),
                radius: elevated ? 18 : 9,
                x: 0,
                y: elevated ? 10 : 5
            )
            .opacity(surfaceOpacity)
        #endif
    }
}

/// Shared edge-to-edge chrome for sheet and split-view headers. Unlike a card it has no
/// rounded outline or elevation, but it uses the same top-lit surface ramp and divider token.
public struct NoopChromeSurface: View {
    public init() {}

    public var body: some View {
        LinearGradient(
            colors: [NoopVisualStyle.surfaceTop, NoopVisualStyle.surfaceBottom],
            startPoint: .top,
            endPoint: .bottom
        )
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(NoopVisualStyle.divider)
                .frame(height: 0.5)
        }
    }
}

public extension View {
    func noopPanel(
        tint: Color? = nil,
        cornerRadius: CGFloat = NoopVisualStyle.cardRadius,
        elevated: Bool = false,
        surfaceOpacity: Double = 1
    ) -> some View {
        background {
            NoopPanelSurface(
                tint: tint,
                cornerRadius: cornerRadius,
                elevated: elevated,
                surfaceOpacity: surfaceOpacity
            )
        }
    }
}
