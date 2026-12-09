package uz.qalqon.app.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import uz.qalqon.app.ai.SensitivityProfile

class SensitivityLabelTest {
    @Test fun savedProfilesKeepTheirThresholdsAndShowLabelsInBlockingOrder() {
        val profiles = SensitivityProfile.entries.sortedByDescending { it.fallbackThreshold }
        assertEquals(listOf("Minimal", "Balanced", "Strict"), profiles.map { it.label { _, _, _, en -> en } })
        assertEquals(listOf("Минимальная", "Сбалансированная", "Строгая"), profiles.map { it.label { _, _, ru, _ -> ru } })
        assertEquals(listOf("Minimal", "Muvozanatli", "Qat’iy"), profiles.map { it.label { uz, _, _, _ -> uz } })
        assertEquals(listOf("Минимал", "Мувозанатли", "Қатъий"), profiles.map { it.label { _, uzc, _, _ -> uzc } })
        assertEquals(profiles, listOf("strict", "balanced", "default").map { SensitivityProfile.fromKey(it) })
        assertEquals(profiles.last(), SensitivityProfile.fromKey("broad"))
    }
}
