package uz.qalqon.app.security

import java.util.Locale

/** Pure, testable classifier for package-installer screen text and view IDs.
 * Uninstallation must always take precedence over any installation word.
 * Google Play Protect warnings must never be dismissed or obscured.
 * This is a best-effort Accessibility heuristic, not an OS-level policy.
 */
internal object InstallerScreenPolicy {
    data class Assessment(
        val shouldBlock: Boolean,
        val systemWarning: Boolean,
        val playProtectWarning: Boolean = false
    )

    private val installWholeWords = listOf(
        "install", "update",
        "установить", "установка", "обновить", "обновление",
        "o'rnatish", "o'rnat", "yangilash", "yangila",
        "ўрнатиш", "ўрнат", "янгилаш", "янгила",
        "instalar", "installeer"
    )
    private val installSubstrings = listOf("安装")
    private val installPromptQuestions = listOf(
        "продолжить установку",
        "o'rnatasizmi", "o'rnatmoqchimisiz", "o'rnatilsinmi", "o'rnatishni davom ettirish",
        "ўрнатасизми", "ўрнатмоқчимисиз", "ўрнатилсинми", "ўрнатишни давом эттириш",
        "yangilaysizmi", "yangilansinmi", "янгилайсизми", "янгилансинми"
    )
    private val continueButtonPhrases = listOf(
        "continue", "продолжить", "davom etish", "давом этиш",
        "продолжить установку", "o'rnatishni davom ettirish", "ўрнатишни давом эттириш"
    )

    private val uninstall = listOf(
        "uninstall", "un-install", "remove app", "delete app",
        "удалить", "удаление", "деинсталлировать",
        "o'chirish", "o'chirib tashlash", "olib tashlash", "o'chirasizmi", "o'chirilsinmi",
        "ўчириш", "ўчириб ташлаш", "олиб ташлаш", "ўчирасизми", "ўчирилсинми",
        "desinstalar", "désinstaller", "deinstallieren", "卸载", "解除安裝", "アンインストール"
    )
    private val cancel = listOf(
        "cancel", "отмена", "отменить", "отклонить", "отказаться",
        "bekor", "бекор", "deny", "не устанавливать", "do not install", "don't install",
        "o'rnatmaslik", "ўрнатмаслик", "rad etish", "рад этиш"
    )
    private val cancelButtonWholeWords = listOf("no", "нет", "yo'q", "йўқ")
    private val installNegations = listOf(
        "do not install", "don't install", "не устанавливать", "o'rnatmaslik", "ўрнатмаслик"
    )
    private val terminalStatusPhrases = listOf(
        "app installed", "app not installed",
        "установка отклонена", "установка отменена", "установка завершена", "установка не выполнена",
        "приложение установлено", "приложение не установлено",
        "o'rnatish bekor qilindi", "o'rnatish rad etildi", "ilova o'rnatildi", "ilova o'rnatilmadi",
        "ўрнатиш бекор қилинди", "ўрнатиш рад этилди", "илова ўрнатилди", "илова ўрнатилмади"
    )

    private val danger = listOf(
        "harmful app", "unsafe app", "dangerous app", "вредонос", "опасное приложение",
        "zararli ilova", "xavfli ilova", "зарарли илова", "хавфли илова"
    )
    private val uninstallClasses = listOf("uninstall", "removeapplication", "deleteapplication", "packageuninstaller")
    private val permissionClasses = listOf("grantpermissions", "requestrole", "managepermissions", "permissiondialog")
    private val runtimePermissionPhrases = listOf(
        "while using the app", "only this time", "don't allow",
        "при использовании приложения", "только в этот раз", "только этот раз", "не разрешать", "запретить",
        "ilovadan foydalanganda", "ilovadan foydalanishda", "faqat bu safar", "faqat shu safar",
        "ruxsat bermaslik", "ruxsat berilmasin",
        "иловадан фойдаланганда", "фақат бу сафар", "фақат шу сафар",
        "рухсат бермаслик", "рухсат берилмасин"
    )

    private val playProtectPackages = setOf("com.android.vending", "com.google.android.gms")
    private val playProtectClassMarkers = listOf(
        "playprotect", "verifyapps", "verifier", "packagewarning", "harmfulapp", "unrecognizedapp"
    )
    private val playProtectViewIdMarkers = listOf(
        "play_protect", "playprotect", "verify_apps", "verifyapps",
        "harmful_app", "unsafe_app", "install_anyway", "verifier_warning"
    )
    private val playProtectPhrases = listOf(
        "play protect", "blocked by play protect", "harmful app blocked", "unsafe app blocked",
        "send app for scanning", "doesn't recognize this app's developer", "unrecognized app",
        "play защита", "play защитой", "play защиты", "заблокировано google play", "заблокировано play",
        "вредоносное приложение заблокировано", "небезопасное приложение заблокировано",
        "отправить приложение на проверку", "не распознает разработчика",
        "play himoya", "play protect tomonidan bloklandi", "zararli ilova bloklandi",
        "xavfli ilova bloklandi", "ilovani tekshirish uchun yuborish",
        "ishlab chiquvchisini tanimadi", "ishlab chiquvchini tanimadi",
        "play ҳимоя", "play protect томонидан блокланди", "зарарли илова блокланди",
        "хавфли илова блокланди", "иловани текшириш учун юбориш",
        "ишлаб чиқувчисини танимади", "ишлаб чиқувчини танимади"
    )
    private val playProtectOverrideButtons = listOf(
        "install anyway", "все равно установить", "установить все равно",
        "baribir o'rnatish", "барибир ўрнатиш"
    )

    private val actionButtonViewIds = setOf(
        "button1", "button2", "button3",
        "ok_button", "cancel_button", "positive_button", "negative_button", "neutral_button",
        "btn_ok", "btn_cancel", "ok_btn", "cancel_btn", "button_ok", "button_cancel",
        "left_button", "right_button",
        "install_button", "btn_install", "install_btn", "button_install",
        "install_confirm_ok", "install_confirm_cancel",
        "confirm_button", "btn_confirm", "continue_button", "btn_continue",
        "install_anyway", "install_anyway_button",
        "uninstall_button", "btn_uninstall",
        "permission_allow_button", "permission_allow_foreground_only_button",
        "permission_allow_one_time_button", "permission_deny_button",
        "permission_deny_and_dont_ask_again_button"
    )
    private val installButtonViewIds = setOf(
        "install_button", "btn_install", "install_btn", "button_install", "install_confirm_ok"
    )
    private val cancelButtonViewIds = setOf(
        "cancel_button", "btn_cancel", "cancel_btn", "button_cancel",
        "install_confirm_cancel", "negative_button", "button2"
    )
    private val installConfirmViewIds = setOf(
        "install_confirm_question", "install_confirm_question_update",
        "install_confirm_question_update_system", "install_confirm_panel",
        "install_confirm", "install_confirm_title", "install_confirm_layout",
        "pkg_install_confirm", "install_app_info", "install_dialog"
    )
    private val uninstallViewIds = setOf(
        "uninstall_confirm", "uninstall_activity_snippet", "uninstall_question",
        "uninstall_button", "btn_uninstall", "keep_data_checkbox", "keep_data"
    )
    private val permissionViewIds = setOf(
        "permission_allow_button", "permission_allow_foreground_only_button",
        "permission_allow_one_time_button", "permission_deny_button",
        "permission_deny_and_dont_ask_again_button", "permission_message", "grant_dialog"
    )
    private val untrustedAppLabelViewIds = setOf("app_name", "app_label", "apk_name")

    internal fun normalizeText(raw: String): String {
        if (raw.isEmpty()) return ""
        val lower = raw.lowercase(Locale.ROOT)
        val sb = StringBuilder(lower.length)
        for (ch in lower) {
            when (ch) {
                '\u2018', '\u2019', '\u02BB', '\u02BC', '`', '\u00B4' -> sb.append('\'')
                '\u0451' -> sb.append('\u0435')
                else -> sb.append(ch)
            }
        }
        return sb.toString()
    }

    internal fun resourceEntryName(viewId: String): String {
        val trimmed = viewId.trim().lowercase(Locale.ROOT)
        val idx = trimmed.indexOf(":id/")
        return if (idx >= 0) trimmed.substring(idx + 4) else trimmed
    }

    private fun containsWholeWord(text: String, word: String): Boolean {
        val wordLen = word.length
        val textLen = text.length
        var index = text.indexOf(word, 0)
        while (index >= 0) {
            val beforeOk = index == 0 || !Character.isLetter(text.codePointBefore(index))
            val end = index + wordLen
            val afterOk = end >= textLen || !Character.isLetter(text.codePointAt(end))
            if (beforeOk && afterOk) return true
            index = text.indexOf(word, index + 1)
        }
        return false
    }

    fun isUninstallScreen(className: String): Boolean {
        if (className.isEmpty()) return false
        val name = className.lowercase(Locale.ROOT)
        return uninstallClasses.any { it in name }
    }

    fun isPermissionDialog(className: String): Boolean {
        if (className.isEmpty()) return false
        val name = className.lowercase(Locale.ROOT)
        return permissionClasses.any { it in name }
    }

    fun isPlayProtectPackage(packageName: String): Boolean = packageName in playProtectPackages

    fun isPlayProtectClass(className: String): Boolean {
        if (className.isEmpty()) return false
        val name = className.lowercase(Locale.ROOT)
        return playProtectClassMarkers.any { it in name }
    }

    fun isPlayProtectViewId(viewId: String): Boolean {
        if (viewId.isEmpty()) return false
        val lower = viewId.lowercase(Locale.ROOT)
        if (lower.startsWith("com.android.vending:id/") || lower.startsWith("com.google.android.gms:id/")) {
            return true
        }
        val entry = resourceEntryName(lower)
        return playProtectViewIdMarkers.any { it in entry }
    }

    fun isActionButtonViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in actionButtonViewIds

    fun isInstallButtonViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in installButtonViewIds

    fun isCancelButtonViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in cancelButtonViewIds

    fun isInstallConfirmViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in installConfirmViewIds

    fun isUninstallViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in uninstallViewIds

    fun isPermissionViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in permissionViewIds

    fun isUntrustedAppLabelViewId(viewId: String): Boolean =
        viewId.isNotEmpty() && resourceEntryName(viewId) in untrustedAppLabelViewIds

    private fun isInstallPromptText(normText: String): Boolean =
        installPromptQuestions.any { it in normText }

    private fun isInstallCandidate(normText: String): Boolean =
        installWholeWords.any { containsWholeWord(normText, it) } ||
            installSubstrings.any { it in normText } ||
            isInstallPromptText(normText)

    private fun isCancelCandidate(normText: String): Boolean =
        cancel.any { it in normText }

    private fun isCancelButtonText(normBtn: String): Boolean =
        isCancelCandidate(normBtn) || cancelButtonWholeWords.any { containsWholeWord(normBtn, it) }

    private fun isInstallButtonText(normBtn: String): Boolean =
        !isCancelButtonText(normBtn) && isInstallCandidate(normBtn)

    private fun isContinueButtonText(normBtn: String): Boolean =
        continueButtonPhrases.any { containsWholeWord(normBtn, it) || it in normBtn }

    private fun isPermissionButton(normBtn: String): Boolean =
        runtimePermissionPhrases.any { it in normBtn }

    private fun isUninstallButton(normBtn: String): Boolean =
        uninstall.any { it in normBtn } ||
            containsWholeWord(normBtn, "remove") ||
            containsWholeWord(normBtn, "delete") ||
            containsWholeWord(normBtn, "o'chir") ||
            containsWholeWord(normBtn, "ўчир")

    private fun isPlayProtectText(normSystemText: String, normButtons: List<String>): Boolean =
        playProtectPhrases.any { it in normSystemText } ||
            normButtons.any { btn -> playProtectOverrideButtons.any { it in btn } } ||
            playProtectOverrideButtons.any { it in normSystemText }

    /**
     * Structured screen classifier separating clickable action buttons and view IDs from untrusted dialog body text.
     * Play Protect warnings are never blocked or obscured; uninstall and permission prompts are ignored.
     */
    fun assessScreen(
        allVisibleText: String,
        buttonTexts: List<String>,
        strict: Boolean,
        activityClass: String = "",
        viewIds: List<String> = emptyList(),
        buttonViewIds: List<String> = emptyList(),
        windowPackage: String = "",
        systemText: String = allVisibleText
    ): Assessment {
        val normSystemText = normalizeText(systemText)
        val normButtons = buttonTexts.map(::normalizeText).map { it.trim() }.filter { it.isNotEmpty() }

        if (isPlayProtectPackage(windowPackage) ||
            isPlayProtectClass(activityClass) ||
            viewIds.any(::isPlayProtectViewId) ||
            buttonViewIds.any(::isPlayProtectViewId) ||
            isPlayProtectText(normSystemText, normButtons)
        ) {
            return Assessment(shouldBlock = false, systemWarning = true, playProtectWarning = true)
        }

        if (isUninstallScreen(activityClass) ||
            isPermissionDialog(activityClass) ||
            viewIds.any(::isUninstallViewId) ||
            buttonViewIds.any(::isUninstallViewId) ||
            viewIds.any(::isPermissionViewId) ||
            buttonViewIds.any(::isPermissionViewId)
        ) {
            return Assessment(shouldBlock = false, systemWarning = false)
        }

        if (normButtons.isEmpty() && buttonViewIds.isEmpty()) {
            return assess(systemText, strict, activityClass)
        }

        val hasInstallConfirmId = viewIds.any(::isInstallConfirmViewId)
        val hasContinueBtn = normButtons.any(::isContinueButtonText)
        val hasInstallBtn = normButtons.any(::isInstallButtonText) ||
            buttonViewIds.any(::isInstallButtonViewId) ||
            (hasContinueBtn && (hasInstallConfirmId || isInstallPromptText(normSystemText)))
        val hasCancelBtn = normButtons.any(::isCancelButtonText) ||
            buttonViewIds.any(::isCancelButtonViewId)
        val hasUninstallBtn = normButtons.any(::isUninstallButton)
        val hasPermissionBtn = normButtons.any(::isPermissionButton)

        if (hasUninstallBtn && !hasInstallBtn) return Assessment(false, false)
        if (hasPermissionBtn && !hasInstallBtn) return Assessment(false, false)

        val dangerCandidate = danger.any { it in normSystemText }
        if (dangerCandidate && (hasInstallBtn || hasCancelBtn)) {
            return Assessment(shouldBlock = true, systemWarning = true, playProtectWarning = false)
        }
        return Assessment(hasInstallBtn && hasCancelBtn && strict, false)
    }

    fun assess(visibleText: String, strict: Boolean, activityClass: String = ""): Assessment {
        val normText = normalizeText(visibleText)
        if (isPlayProtectClass(activityClass) || isPlayProtectText(normText, emptyList())) {
            return Assessment(shouldBlock = false, systemWarning = true, playProtectWarning = true)
        }
        if (isUninstallScreen(activityClass) || isPermissionDialog(activityClass)) return Assessment(false, false)

        var strippedForInstall = normText
        for (neg in installNegations) {
            strippedForInstall = strippedForInstall.replace(neg, " ")
        }
        val dangerCandidate = danger.any { it in normText }
        val installCandidate = isInstallCandidate(strippedForInstall)
        val cancelCandidate = isCancelCandidate(normText)

        if (dangerCandidate && installCandidate && cancelCandidate) return Assessment(true, true)
        if (terminalStatusPhrases.any { it in normText }) return Assessment(false, false)
        if (uninstall.any { it in normText }) return Assessment(false, false)
        if (runtimePermissionPhrases.any { it in normText }) return Assessment(false, false)
        return Assessment(installCandidate && cancelCandidate && strict, false)
    }
}
