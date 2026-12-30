package org.nostrcivic.mobile.spec

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class LanguageSpec(
    val code: String,
    val nativeName: String,
    val englishName: String,
    val dir: String
) {
    val isRtl: Boolean get() = dir == "rtl"
}

data class WardSpec(
    val id: String,
    val name: String,
    val geohash7: String
)

data class CitySpec(
    val code: String,
    val name: String,
    val defaultGeohash7: String,
    val wards: List<WardSpec>
)

data class StateSpec(
    val code: String,
    val name: String,
    val cities: List<CitySpec>
)

data class ModuleSpec(
    val id: String,
    val viewId: String,
    val titleKey: String,
    val subtitleKey: String,
    val defaultEnabled: Boolean,
    val required: Boolean,
    val dockEligible: Boolean,
    val requiresMicroRelay: Boolean,
    val accentToken: String,
    val badgeGlyph: String
)

data class SliderControlSpec(
    val id: String,
    val label: String,
    val min: Int,
    val max: Int,
    val default: Int,
    val unit: String
)

data class RoleToggleSpec(
    val id: String,
    val label: String,
    val description: String,
    val default: Boolean,
    val requiresPrivacyConsent: Boolean,
    val consentLabel: String?
)

data class CategorySpec(
    val id: String,
    val ruleId: String,
    val slaDays: Int,
    val labelKey: String
)

data class UiSpecBundle(
    val languages: List<LanguageSpec>,
    val translations: Map<String, Map<String, String>>,
    val states: List<StateSpec>,
    val modules: List<ModuleSpec>,
    val categories: List<CategorySpec>,
    val governorSliders: List<SliderControlSpec>,
    val siraRoleToggles: List<RoleToggleSpec>
) {
    fun t(langCode: String, key: String, fallback: String? = null): String {
        val exact = translations[langCode]?.get(key)
        if (!exact.isNullOrBlank()) return exact
        val en = translations["en-IN"]?.get(key)
        if (!en.isNullOrBlank()) return en
        return fallback ?: key
    }

    fun isRtl(langCode: String): Boolean =
        languages.firstOrNull { it.code == langCode }?.isRtl ?: false

    fun languageMeta(langCode: String): LanguageSpec =
        languages.firstOrNull { it.code == langCode }
            ?: LanguageSpec("en-IN", "English", "English", "ltr")
}

object UiSpecLoader {
    private const val BASE32 = "0123456789bcdefghjkmnpqrstuvwxyz"
    private val GEOHASH7_RE = Regex("^[0-9bcdefghjkmnpqrstuvwxyz]{7}$")

    fun isValidGeohash7(gh: String): Boolean = GEOHASH7_RE.matches(gh)

    fun deriveWardGeohash7(prefix5: String, seedText: String): String {
        val cleaned = buildString {
            for (ch in prefix5.lowercase()) {
                if (ch in BASE32) append(ch)
            }
            while (length < 5) append('t')
        }.take(5)
        var h = 2166136261u
        val seed = seedText.ifBlank { "ward" }
        for (ch in seed) {
            h = h xor ch.code.toUInt()
            h *= 16777619u
        }
        val c6 = BASE32[(h % 32u).toInt()]
        val c7 = BASE32[((h shr 5) % 32u).toInt()]
        return "$cleaned$c6$c7"
    }

    fun loadFromAssets(context: Context): UiSpecBundle {
        fun readAsset(name: String): String =
            context.assets.open("ui-spec/$name").bufferedReader(Charsets.UTF_8).use { it.readText() }
        return parseBundle(
            i18nJson = readAsset("i18n.json"),
            locationsJson = readAsset("locations.json"),
            modulesJson = readAsset("modules.json"),
            screensJson = readAsset("screens.json")
        )
    }

    fun parseBundle(
        i18nJson: String,
        locationsJson: String,
        modulesJson: String,
        screensJson: String
    ): UiSpecBundle {
        val i18nObj = JSONObject(i18nJson)
        val langArr = i18nObj.getJSONArray("languages")
        val languages = buildList {
            for (i in 0 until langArr.length()) {
                val o = langArr.getJSONObject(i)
                add(
                    LanguageSpec(
                        code = o.getString("code"),
                        nativeName = o.getString("nativeName"),
                        englishName = o.getString("englishName"),
                        dir = o.optString("dir", "ltr")
                    )
                )
            }
        }
        val transRoot = i18nObj.getJSONObject("translations")
        val translations = buildMap {
            val langKeys = transRoot.keys()
            while (langKeys.hasNext()) {
                val lc = langKeys.next()
                val lm = transRoot.getJSONObject(lc)
                val inner = buildMap {
                    val ks = lm.keys()
                    while (ks.hasNext()) {
                        val k = ks.next()
                        put(k, lm.optString(k, ""))
                    }
                }
                put(lc, inner)
            }
        }

        val statesArr = JSONObject(locationsJson).getJSONArray("states")
        val states = buildList {
            for (i in 0 until statesArr.length()) {
                val st = statesArr.getJSONObject(i)
                val citiesArr = st.getJSONArray("cities")
                val cities = buildList {
                    for (j in 0 until citiesArr.length()) {
                        val c = citiesArr.getJSONObject(j)
                        val wardsArr = c.getJSONArray("wards")
                        val wards = buildList {
                            for (w in 0 until wardsArr.length()) {
                                val wo = wardsArr.getJSONObject(w)
                                add(
                                    WardSpec(
                                        id = wo.getString("id"),
                                        name = wo.getString("name"),
                                        geohash7 = wo.getString("geohash7")
                                    )
                                )
                            }
                        }
                        add(
                            CitySpec(
                                code = c.getString("code"),
                                name = c.getString("name"),
                                defaultGeohash7 = c.getString("defaultGeohash7"),
                                wards = wards
                            )
                        )
                    }
                }
                add(StateSpec(st.getString("code"), st.getString("name"), cities))
            }
        }

        val modArr = JSONObject(modulesJson).getJSONArray("modules")
        val modules = buildList {
            for (i in 0 until modArr.length()) {
                val m = modArr.getJSONObject(i)
                add(
                    ModuleSpec(
                        id = m.getString("id"),
                        viewId = m.getString("viewId"),
                        titleKey = m.getString("titleKey"),
                        subtitleKey = m.getString("subtitleKey"),
                        defaultEnabled = m.optBoolean("defaultEnabled", false),
                        required = m.optBoolean("required", false),
                        dockEligible = m.optBoolean("dockEligible", false),
                        requiresMicroRelay = m.optBoolean("requiresMicroRelay", false),
                        accentToken = m.optString("accentToken", "accent"),
                        badgeGlyph = m.optString("badgeGlyph", "S")
                    )
                )
            }
        }

        val screensObj = JSONObject(screensJson).getJSONObject("screens")
        val civicSections = screensObj.getJSONObject("civic_report_form").getJSONArray("sections")
        val categories = extractItemsArray(civicSections, "categories").let { arr ->
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        CategorySpec(
                            id = o.getString("id"),
                            ruleId = o.getString("ruleId"),
                            slaDays = o.optInt("slaDays", 3),
                            labelKey = o.getString("labelKey")
                        )
                    )
                }
            }
        }

        val nodeSections = screensObj.getJSONObject("phone_node_controls").getJSONArray("sections")
        val sliders = extractControlsArray(nodeSections, "governor_sliders").let { arr ->
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        SliderControlSpec(
                            id = o.getString("id"),
                            label = o.getString("label"),
                            min = o.getInt("min"),
                            max = o.getInt("max"),
                            default = o.getInt("default"),
                            unit = o.optString("unit", "")
                        )
                    )
                }
            }
        }
        val roleToggles = extractControlsArray(nodeSections, "sira_roles").let { arr ->
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        RoleToggleSpec(
                            id = o.getString("id"),
                            label = o.getString("label"),
                            description = o.optString("description", ""),
                            default = o.optBoolean("default", false),
                            requiresPrivacyConsent = o.optBoolean("requiresPrivacyConsent", false),
                            consentLabel = o.optString("consentLabel").ifBlank { null }
                        )
                    )
                }
            }
        }

        return UiSpecBundle(
            languages = languages,
            translations = translations,
            states = states,
            modules = modules,
            categories = categories,
            governorSliders = sliders,
            siraRoleToggles = roleToggles
        )
    }

    private fun extractItemsArray(sections: JSONArray, sectionId: String): JSONArray {
        for (i in 0 until sections.length()) {
            val s = sections.getJSONObject(i)
            if (s.optString("id") == sectionId) return s.getJSONArray("items")
        }
        return JSONArray()
    }

    private fun extractControlsArray(sections: JSONArray, sectionId: String): JSONArray {
        for (i in 0 until sections.length()) {
            val s = sections.getJSONObject(i)
            if (s.optString("id") == sectionId) return s.getJSONArray("controls")
        }
        return JSONArray()
    }
}
