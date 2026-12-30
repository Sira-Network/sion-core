package org.nostrcivic.mobile.ui.theme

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

val LocalHorizonColors = staticCompositionLocalOf { DarkHorizonColors }

@Composable
fun HorizonTheme(
    darkTheme: Boolean,
    easyView: Boolean,
    isRtl: Boolean,
    content: @Composable () -> Unit
) {
    val minTap = if (easyView) HorizonTypographyTokens.easyMinTapDp.dp else HorizonTypographyTokens.normalMinTapDp.dp
    val hc = (if (darkTheme) DarkHorizonColors else LightHorizonColors).copy(minTapDp = minTap)

    val bodySp = (if (easyView) HorizonTypographyTokens.easyBodySp else HorizonTypographyTokens.normalBodySp).sp
    val titleSp = (if (easyView) HorizonTypographyTokens.easyTitleSp else HorizonTypographyTokens.normalTitleSp).sp
    val capSp = (if (easyView) HorizonTypographyTokens.easyCaptionSp else HorizonTypographyTokens.normalCaptionSp).sp

    val m3Colors = if (darkTheme) {
        darkColorScheme(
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
