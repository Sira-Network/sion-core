package org.nostrcivic.mobile.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.nostrcivic.mobile.generated.HorizonPaletteDark
import org.nostrcivic.mobile.generated.HorizonPaletteLight
import org.nostrcivic.mobile.generated.HorizonTypographyTokens
import org.nostrcivic.mobile.state.HorizonColorSchemeMode
import org.nostrcivic.mobile.state.HorizonThemePalette

@Immutable
data class HorizonColors(
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val text: Color,
    val muted: Color,
    val border: Color,
    val accent: Color,
    val accent2: Color,
    val accentSoft: Color,
    val green: Color,
    val amber: Color,
    val danger: Color,
    val minTapDp: Dp
)

private val DarkHorizonColors = HorizonColors(
    bg = Color(HorizonPaletteDark.bg),
    surface = Color(HorizonPaletteDark.surface),
    surface2 = Color(HorizonPaletteDark.surface2),
    text = Color(HorizonPaletteDark.text),
    muted = Color(HorizonPaletteDark.muted),
    border = Color(HorizonPaletteDark.border),
    accent = Color(HorizonPaletteDark.accent),
    accent2 = Color(HorizonPaletteDark.accent2),
    accentSoft = Color(HorizonPaletteDark.accentSoft),
    green = Color(HorizonPaletteDark.green),
    amber = Color(HorizonPaletteDark.amber),
    danger = Color(HorizonPaletteDark.danger),
    minTapDp = HorizonTypographyTokens.normalMinTapDp.dp
)

private val LightHorizonColors = HorizonColors(
    bg = Color(HorizonPaletteLight.bg),
    surface = Color(HorizonPaletteLight.surface),
    surface2 = Color(HorizonPaletteLight.surface2),
    text = Color(HorizonPaletteLight.text),
    muted = Color(HorizonPaletteLight.muted),
    border = Color(HorizonPaletteLight.border),
    accent = Color(HorizonPaletteLight.accent),
    accent2 = Color(HorizonPaletteLight.accent2),
    accentSoft = Color(HorizonPaletteLight.accentSoft),
    green = Color(HorizonPaletteLight.green),
    amber = Color(HorizonPaletteLight.amber),
    danger = Color(HorizonPaletteLight.danger),
    minTapDp = HorizonTypographyTokens.normalMinTapDp.dp
)

// Skyline palette (matches Web CSS 1:1)
private val SkylineLightColors = HorizonColors(
    bg = Color(0xFFFFFFFF),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFF1F3F5),
    text = Color(0xFF0B0F14),
    muted = Color(0xFF42576C),
    border = Color(0xFFD4DBE2),
    accent = Color(0xFF0085FF),
    accent2 = Color(0xFF0070D9),
    accentSoft = Color(0xFFE8F4FF),
    green = Color(0xFF15803D),
    amber = Color(0xFFB45309),
    danger = Color(0xFFB91C1C),
    minTapDp = HorizonTypographyTokens.normalMinTapDp.dp
)

private val SkylineDarkColors = HorizonColors(
    bg = Color(0xFF161E27),
    surface = Color(0xFF1E2936),
    surface2 = Color(0xFF253342),
    text = Color(0xFFF1F3F5),
    muted = Color(0xFF8C9EB2),
    border = Color(0xFF2E4052),
    accent = Color(0xFF208BFE),
    accent2 = Color(0xFF0085FF),
    accentSoft = Color(0xFF152E47),
    green = Color(0xFF22C55E),
    amber = Color(0xFFF59E0B),
    danger = Color(0xFFEF4444),
    minTapDp = HorizonTypographyTokens.normalMinTapDp.dp
)

// Amethyst palette (matches Web CSS 1:1)
private val AmethystLightColors = HorizonColors(
    bg = Color(0xFFFFFFFF),
    surface = Color(0xFFF4F5F9),
    surface2 = Color(0xFFE6E8F2),
    text = Color(0xFF171923),
    muted = Color(0xFF5B617A),
    border = Color(0xFFD9DCEB),
    accent = Color(0xFF563ACC),
    accent2 = Color(0xFF6364FF),
    accentSoft = Color(0xFFECEBFF),
    green = Color(0xFF15803D),
    amber = Color(0xFFB45309),
    danger = Color(0xFFB91C1C),
    minTapDp = HorizonTypographyTokens.normalMinTapDp.dp
)

private val AmethystDarkColors = HorizonColors(
    bg = Color(0xFF191B22),
    surface = Color(0xFF282C37),
    surface2 = Color(0xFF313543),
    text = Color(0xFFFFFFFF),
    muted = Color(0xFF9BAEC8),
    border = Color(0xFF393F4F),
    accent = Color(0xFF6364FF),
    accent2 = Color(0xFF858AFA),
    accentSoft = Color(0xFF2B2A4C),
    green = Color(0xFF22C55E),
    amber = Color(0xFFF59E0B),
    danger = Color(0xFFEF4444),
    minTapDp = HorizonTypographyTokens.normalMinTapDp.dp
)

val LocalHorizonColors = staticCompositionLocalOf { DarkHorizonColors }

@Composable
fun HorizonTheme(
    darkTheme: Boolean,
    easyView: Boolean,
    isRtl: Boolean,
    palette: HorizonThemePalette = HorizonThemePalette.HORIZON,
    colorSchemeMode: HorizonColorSchemeMode = if (darkTheme) HorizonColorSchemeMode.DARK else HorizonColorSchemeMode.LIGHT,
    content: @Composable () -> Unit
) {
    val resolvedDark = when (colorSchemeMode) {
        HorizonColorSchemeMode.SYSTEM -> isSystemInDarkTheme()
        HorizonColorSchemeMode.LIGHT -> false
        HorizonColorSchemeMode.DARK -> true
    }
    val minTap = if (easyView) HorizonTypographyTokens.easyMinTapDp.dp else HorizonTypographyTokens.normalMinTapDp.dp
    val base = when (palette) {
        HorizonThemePalette.HORIZON -> if (resolvedDark) DarkHorizonColors else LightHorizonColors
        HorizonThemePalette.SKYLINE -> if (resolvedDark) SkylineDarkColors else SkylineLightColors
        HorizonThemePalette.AMETHYST -> if (resolvedDark) AmethystDarkColors else AmethystLightColors
    }
    val hc = base.copy(minTapDp = minTap)

    val bodySp = (if (easyView) HorizonTypographyTokens.easyBodySp else HorizonTypographyTokens.normalBodySp).sp
    val titleSp = (if (easyView) HorizonTypographyTokens.easyTitleSp else HorizonTypographyTokens.normalTitleSp).sp
    val capSp = (if (easyView) HorizonTypographyTokens.easyCaptionSp else HorizonTypographyTokens.normalCaptionSp).sp

    val m3Colors = if (resolvedDark) {
        darkColorScheme(
            primary = hc.accent2,
            secondary = hc.accent,
            background = hc.bg,
            surface = hc.surface,
            surfaceVariant = hc.surface2,
            onPrimary = Color.White,
            onBackground = hc.text,
            onSurface = hc.text,
            onSurfaceVariant = hc.muted,
            error = hc.danger,
            outline = hc.border
        )
    } else {
        lightColorScheme(
            primary = hc.accent,
            secondary = hc.accent2,
            background = hc.bg,
            surface = hc.surface,
            surfaceVariant = hc.surface2,
            onPrimary = Color.White,
            onBackground = hc.text,
            onSurface = hc.text,
            onSurfaceVariant = hc.muted,
            error = hc.danger,
            outline = hc.border
        )
    }

    val typography = Typography(
        titleLarge = TextStyle(fontSize = titleSp, fontWeight = FontWeight.Bold, color = hc.text),
        titleMedium = TextStyle(fontSize = (bodySp.value + 1).sp, fontWeight = FontWeight.SemiBold, color = hc.text),
        bodyMedium = TextStyle(fontSize = bodySp, lineHeight = (bodySp.value * 1.45f).sp, color = hc.text),
        bodySmall = TextStyle(fontSize = capSp, color = hc.muted),
        labelLarge = TextStyle(fontSize = capSp, fontWeight = FontWeight.SemiBold)
    )

    CompositionLocalProvider(
        LocalHorizonColors provides hc,
        LocalLayoutDirection provides if (isRtl) LayoutDirection.Rtl else LayoutDirection.Ltr
    ) {
        MaterialTheme(colorScheme = m3Colors, typography = typography, content = content)
    }
}
