package org.nostrcivic.mobile.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.spec.ModuleSpec
import org.nostrcivic.mobile.spec.RoleToggleSpec
import org.nostrcivic.mobile.spec.SliderControlSpec
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun HorizonCard(
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit
) {
    val hc = LocalHorizonColors.current
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(HorizonShapeTokens.cardDp.dp),
        colors = CardDefaults.cardColors(containerColor = hc.surface),
        border = BorderStroke(1.dp, hc.border)
    ) {
        Column(
            modifier = Modifier.padding(HorizonShapeTokens.lgDp.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            content()
        }
    }
}

@Composable
fun DeclarativeModuleToggleList(
    modules: List<ModuleSpec>,
    enabledIds: Set<String>,
    titleResolver: (ModuleSpec) -> String,
    subtitleResolver: (ModuleSpec) -> String,
    onToggle: (String, Boolean) -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        modules.forEach { mod ->
            val checked = mod.required || mod.id in enabledIds
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(
                        text = if (mod.required) "${titleResolver(mod)} (Core)" else titleResolver(mod),
                        style = MaterialTheme.typography.titleMedium,
                        color = hc.text
                    )
                    Text(
                        text = subtitleResolver(mod),
                        style = MaterialTheme.typography.bodySmall,
                        color = hc.muted
                    )
                }
                Switch(
                    checked = checked,
                    enabled = !mod.required,
                    onCheckedChange = { onToggle(mod.id, it) },
                    colors = SwitchDefaults.colors(
                        checkedTrackColor = hc.accent,
                        checkedThumbColor = Color.White,
                        disabledCheckedTrackColor = hc.accent.copy(alpha = 0.65f),
                        disabledCheckedThumbColor = Color.White,
                        disabledCheckedBorderColor = hc.accent
                    )
                )
            }
        }
    }
}

@Composable
fun DeclarativeSliderGroup(
    specs: List<SliderControlSpec>,
    values: Map<String, Int>,
    onChange: (String, Int) -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        specs.forEach { spec ->
            val v = values[spec.id] ?: spec.default
            val display = if (spec.unit == "dC") "${v / 10}.${v % 10} °C" else "$v ${spec.unit}"
            Column {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(spec.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium, color = hc.text)
                    Text(display, style = MaterialTheme.typography.bodySmall, color = hc.accent)
                }
                Slider(
                    value = v.toFloat(),
                    onValueChange = { onChange(spec.id, it.toInt()) },
                    valueRange = spec.min.toFloat()..spec.max.toFloat()
                )
            }
        }
    }
}

@Composable
fun DeclarativeRoleToggleGroup(
    specs: List<RoleToggleSpec>,
    values: Map<String, Boolean>,
    onToggle: (String, Boolean) -> Unit
) {
    val hc = LocalHorizonColors.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        specs.forEach { role ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Text(role.label, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold, color = hc.text)
                    if (role.description.isNotBlank()) {
                        Text(role.description, style = MaterialTheme.typography.bodySmall, color = hc.muted)
                    }
                }
                Switch(
                    checked = values[role.id] ?: role.default,
                    onCheckedChange = { onToggle(role.id, it) }
                )
            }
        }
    }
}
