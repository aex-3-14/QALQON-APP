package uz.qalqon.app.ui

import uz.qalqon.app.ai.SensitivityProfile

// The stored and model keys describe calibration. Labels describe blocking sensitivity.
internal fun SensitivityProfile.label(localize: (String, String, String, String) -> String): String =
    when (this) {
        SensitivityProfile.STRICT -> localize("Minimal", "Минимал", "Минимальная", "Minimal")
        SensitivityProfile.BALANCED -> localize("Muvozanatli", "Мувозанатли", "Сбалансированная", "Balanced")
        SensitivityProfile.DEFAULT -> localize("Qat’iy", "Қатъий", "Строгая", "Strict")
    }
