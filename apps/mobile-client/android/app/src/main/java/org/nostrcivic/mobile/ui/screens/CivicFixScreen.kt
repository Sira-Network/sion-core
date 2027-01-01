package org.nostrcivic.mobile.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nostrcivic.mobile.generated.HorizonShapeTokens
import org.nostrcivic.mobile.spec.UiSpecBundle
import org.nostrcivic.mobile.state.HorizonUiState
import org.nostrcivic.mobile.state.PhotoAttachment
import org.nostrcivic.mobile.ui.components.HorizonCard
import org.nostrcivic.mobile.ui.theme.LocalHorizonColors

@Composable
fun CivicFixScreen(
    state: HorizonUiState,
    spec: UiSpecBundle,
    t: (String, String?) -> String,
    onChangeRole: (String) -> Unit,
    onSelectLocation: (String, String, String, String) -> Unit,
    onSubmitReport: (String, String, String, PhotoAttachment?) -> Unit,
    onCosign: (String) -> Unit,
    onTakeCameraPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onPickGalleryPhoto: ((PhotoAttachment) -> Unit) -> Unit,
    onBack: () -> Unit
) {
    val hc = LocalHorizonColors.current
    val curState = spec.states.firstOrNull { it.code == state.selectedStateCode } ?: spec.states.first()
    val curCity = curState.cities.firstOrNull { it.code == state.selectedCityCode } ?: curState.cities.first()
    var selectedRuleId by remember { mutableStateOf(spec.categories.first().ruleId) }
    var customLocality by remember { mutableStateOf("") }
    var headline by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var attachment by remember { mutableStateOf<PhotoAttachment?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                OutlinedButton(onClick = onBack) { Text("Back to Feed") }
                Text(t("civicAppName", "Civic Fix"), style = MaterialTheme.typography.titleLarge, color = hc.text)
            }
        }

        item {
            HorizonCard {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = state.reporterRole == "resident",
                        onClick = { onChangeRole("resident") },
                        label = { Text(t("roleResident", "I Live Here")) }
                    )
                    FilterChip(
                        selected = state.reporterRole == "visitor",
                        onClick = { onChangeRole("visitor") },
                        label = { Text(t("roleVisitor", "Visiting / Reporter")) }
                    )
                }

                Text("State / UT (${spec.states.size})", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    spec.states.forEach { st ->
                        FilterChip(
                            selected = st.code == curState.code,
                            onClick = {
                                val firstCity = st.cities.first()
                                val firstWard = firstCity.wards.firstOrNull()?.id ?: ""
                                onSelectLocation(st.code, firstCity.code, firstWard, "")
                            },
                            label = { Text(st.name) }
                        )
                    }
                }

                Text("City / District", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    curState.cities.forEach { c ->
                        FilterChip(
                            selected = c.code == curCity.code,
                            onClick = { onSelectLocation(curState.code, c.code, c.wards.firstOrNull()?.id ?: "", "") },
                            label = { Text(c.name) }
                        )
                    }
                }

                Text("Ward / Locality", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    curCity.wards.forEach { w ->
                        FilterChip(
                            selected = w.id == state.selectedWardId,
                            onClick = { onSelectLocation(curState.code, curCity.code, w.id, "") },
                            label = { Text(w.name) }
                        )
                    }
                }

                OutlinedTextField(
                    value = customLocality,
                    onValueChange = {
                        customLocality = it
                        onSelectLocation(curState.code, curCity.code, state.selectedWardId, it)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text(t("customAreaPlaceholder", "Or enter town / village / street")) },
                    singleLine = true,
                    shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp)
                )

                Text("Problem Type", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    spec.categories.forEach { cat ->
                        FilterChip(
                            selected = cat.ruleId == selectedRuleId,
                            onClick = { selectedRuleId = cat.ruleId },
                            label = { Text(t(cat.labelKey, cat.id)) }
                        )
                    }
                }

                OutlinedTextField(
                    value = headline,
                    onValueChange = { if (it.length <= 100) headline = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text(t("titlePlaceholder", "Short headline")) },
                    singleLine = true,
                    shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp)
                )
                OutlinedTextField(
                    value = description,
                    onValueChange = { if (it.length <= 500) description = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text(t("issuePlaceholder", "Describe the problem and landmark...")) },
                    minLines = 2,
                    shape = RoundedCornerShape(HorizonShapeTokens.inputDp.dp)
                )
                if (attachment != null) {
                    Text(attachment!!.note, style = MaterialTheme.typography.bodySmall, color = hc.green)
                }
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onTakeCameraPhoto { attachment = it } }) { Text(t("btnCamera", "Camera")) }
                    OutlinedButton(onClick = { onPickGalleryPhoto { attachment = it } }) { Text(t("btnPhoto", "Photo")) }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    Button(
                        onClick = {
                            onSubmitReport(selectedRuleId, headline, description, attachment)
                            headline = ""
                            description = ""
                            attachment = null
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = hc.accent2),
                        shape = RoundedCornerShape(HorizonShapeTokens.buttonDp.dp)
                    ) {
                        Text(t("btnSubmitIssue", "Send Report"), color = Color.White, fontWeight = FontWeight.Bold)
                    }
                }
                Text("Any photo works — we automatically resize & strip hidden location tags.", style = MaterialTheme.typography.bodySmall, color = hc.muted)
            }
        }

        items(state.issues, key = { it.id }, contentType = { "civic_issue" }) { issue ->
            HorizonCard {
                Text("${issue.categoryLabel} · ${issue.slaDays}-day SLA", style = MaterialTheme.typography.bodySmall, color = hc.amber, fontWeight = FontWeight.Bold)
                Text(issue.title, style = MaterialTheme.typography.titleMedium, color = hc.text)
                if (issue.summary.isNotBlank()) {
                    Text(issue.summary, style = MaterialTheme.typography.bodyMedium, color = hc.text)
                }
                Text("${issue.wardId} · ${issue.reporterRole}", style = MaterialTheme.typography.bodySmall, color = hc.muted)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onCosign(issue.id) }) {
                        Text("${t("meTooBtn", "Me Too (+1)")} · ${issue.cosigns}")
                    }
                }
            }
        }
    }
}
