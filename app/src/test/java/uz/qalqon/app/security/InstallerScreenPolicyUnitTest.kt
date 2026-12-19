package uz.qalqon.app.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InstallerScreenPolicyUnitTest {

    @Test
    fun ignoresRuntimePermissionPromptsEvenWhenAppNameContainsUpdateOrInstall() {
        assertTrue(InstallerScreenPolicy.isPermissionDialog("com.android.permissioncontroller.permission.ui.GrantPermissionsActivity"))
        assertFalse(
            InstallerScreenPolicy.assess(
                "Allow Software Update to access your location? Allow Deny",
                strict = true,
                activityClass = "com.android.permissioncontroller.permission.ui.GrantPermissionsActivity"
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assess(
                "Allow App Installer to take pictures? While using the app Only this time Don't allow Deny",
                strict = true
            ).shouldBlock
        )
    }

    @Test
    fun continuesBlockingInstallAndAllowingUninstall() {
        assertTrue(InstallerScreenPolicy.assess("Do you want to install this app? Cancel Install", strict = true).shouldBlock)
        assertFalse(InstallerScreenPolicy.assess("Do you want to uninstall this app? Cancel Install", strict = true).shouldBlock)
    }

    @Test
    fun assessScreenDefeatsUntrustedApkLabelBypassUsingButtonStructure() {
        val uninstallLabelAttack = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Uninstall Cleaner Do you want to install this app? Cancel Install",
            buttonTexts = listOf("Cancel", "Install"),
            strict = true
        )
        assertTrue(uninstallLabelAttack.shouldBlock)
        assertFalse(uninstallLabelAttack.systemWarning)

        val permissionLabelAttack = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Only this time Do you want to install this app? Cancel Install",
            buttonTexts = listOf("Cancel", "Install"),
            strict = true
        )
        assertTrue(permissionLabelAttack.shouldBlock)
    }

    @Test
    fun assessScreenAllowsGenuineUninstallAndIgnoresSecurityCenterBodyText() {
        val genuineUninstall = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Do you want to uninstall this app? Cancel Uninstall",
            buttonTexts = listOf("Cancel", "Uninstall"),
            strict = true
        )
        assertFalse(genuineUninstall.shouldBlock)

        val securityCenterSettings = InstallerScreenPolicy.assessScreen(
            allVisibleText = "App install protection enabled. Cancel alerts from settings.",
            buttonTexts = listOf("OK", "Settings"),
            strict = true
        )
        assertFalse(securityCenterSettings.shouldBlock)
    }

    @Test
    fun playProtectWarningsRemainVisibleAndNeverBlocked() {
        val harmfulBlocked = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Harmful app blocked Uninstall Helper Install anyway Cancel",
            buttonTexts = listOf("Cancel", "Install anyway"),
            strict = true,
            windowPackage = "com.android.vending"
        )
        assertFalse(harmfulBlocked.shouldBlock)
        assertTrue(harmfulBlocked.systemWarning)
        assertTrue(harmfulBlocked.playProtectWarning)

        val blockedByPlayProtect = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Blocked by Play Protect. Google Play Protect doesn't recognize this app's developer.",
            buttonTexts = listOf("Got it", "More details"),
            strict = true,
            activityClass = "com.google.android.finsky.protect.VerifyAppsActivity"
        )
        assertFalse(blockedByPlayProtect.shouldBlock)
        assertTrue(blockedByPlayProtect.playProtectWarning)

        val vendingWindow = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Security check",
            buttonTexts = listOf("OK"),
            strict = true,
            windowPackage = "com.android.vending"
        )
        assertFalse(vendingWindow.shouldBlock)
        assertTrue(vendingWindow.playProtectWarning)

        val playProtectViewId = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Warning",
            buttonTexts = listOf("Cancel", "Install"),
            strict = true,
            viewIds = listOf("com.android.vending:id/play_protect_warning"),
            buttonViewIds = listOf("com.android.packageinstaller:id/install_anyway_button")
        )
        assertFalse(playProtectViewId.shouldBlock)
        assertTrue(playProtectViewId.playProtectWarning)
    }

    @Test
    fun spoofedPlayProtectTextInsideUntrustedAppLabelDoesNotBypassInstallBlock() {
        val spoofed = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Blocked by Play Protect Do you want to install this app? Cancel Install",
            buttonTexts = listOf("Cancel", "Install"),
            strict = true,
            viewIds = listOf("com.android.packageinstaller:id/app_name", "com.android.packageinstaller:id/install_confirm_question"),
            buttonViewIds = listOf("android:id/button2", "android:id/button1"),
            systemText = "Do you want to install this app? Cancel Install"
        )
        assertTrue(spoofed.shouldBlock)
        assertFalse(spoofed.playProtectWarning)
    }

    @Test
    fun apkLabeledPlayProtectOrInstallAnywayCannotSpoofPlayProtect() {
        assertTrue(InstallerScreenPolicy.isUntrustedAppLabelViewId("android:id/alertTitle"))
        assertTrue(InstallerScreenPolicy.isUntrustedAppLabelViewId("com.android.packageinstaller:id/install_confirm_question"))
        assertTrue(InstallerScreenPolicy.isUntrustedAppLabelViewId("com.google.android.packageinstaller:id/install_confirm_question_update"))
        assertTrue(InstallerScreenPolicy.isUntrustedAppLabelViewId("com.google.android.packageinstaller:id/install_confirm_question_update_system"))
        assertTrue(InstallerScreenPolicy.isUntrustedAppLabelViewId("com.android.packageinstaller:id/install_confirm_title"))

        // Even if systemText still contains alertTitle / install_confirm_question copy, text alone cannot bypass blocking.
        val labelPlayProtect = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Play Protect Do you want to install Play Protect? Cancel Install",
            buttonTexts = listOf("Cancel", "Install"),
            strict = true,
            activityClass = "com.android.packageinstaller.InstallStart",
            viewIds = listOf("android:id/alertTitle", "com.android.packageinstaller:id/install_confirm_question"),
            buttonViewIds = listOf("android:id/button2", "android:id/button1"),
            windowPackage = "com.google.android.packageinstaller",
            systemText = "Play Protect Do you want to install Play Protect?"
        )
        assertTrue(labelPlayProtect.shouldBlock)
        assertFalse(labelPlayProtect.playProtectWarning)

        val labelInstallAnyway = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Install anyway Do you want to install Install anyway? Cancel Install",
            buttonTexts = listOf("Cancel", "Install"),
            strict = true,
            activityClass = "com.android.packageinstaller.PackageInstallerActivity",
            viewIds = listOf("android:id/alertTitle", "com.android.packageinstaller:id/install_confirm_question"),
            buttonViewIds = listOf("android:id/button2", "android:id/button1"),
            windowPackage = "com.android.packageinstaller",
            systemText = "Install anyway Do you want to install Install anyway?"
        )
        assertTrue(labelInstallAnyway.shouldBlock)
        assertFalse(labelInstallAnyway.playProtectWarning)

        // Button copy "Install anyway" without a trusted Play Protect package/class/viewId also must not bypass blocking.
        val spoofedButtonCopy = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Do you want to install this app? Cancel Install anyway",
            buttonTexts = listOf("Cancel", "Install anyway"),
            strict = true,
            windowPackage = "com.google.android.packageinstaller",
            buttonViewIds = listOf("android:id/button2", "android:id/button1")
        )
        assertTrue(spoofedButtonCopy.shouldBlock)
        assertFalse(spoofedButtonCopy.playProtectWarning)

        // assess() fallback also ignores spoofed Play Protect text when activityClass is not Play Protect.
        val fallbackSpoof = InstallerScreenPolicy.assess(
            visibleText = "Play Protect Do you want to install Play Protect? Cancel Install",
            strict = true,
            activityClass = "com.android.packageinstaller.InstallStart"
        )
        assertTrue(fallbackSpoof.shouldBlock)
        assertFalse(fallbackSpoof.playProtectWarning)

        // Without trusted identifiers, localized Play Protect phrases alone do not set playProtectWarning.
        val textOnly = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Blocked by Play Protect. Play Protect tomonidan bloklandi. Заблокировано Google Play Защитой.",
            buttonTexts = listOf("Got it"),
            strict = true
        )
        assertFalse(textOnly.playProtectWarning)
    }

    @Test
    fun uzbekLatinAndCyrillicInstallerScreensAreClassifiedAccurately() {
        // Official Android CLDR Uzbek Latin uses U+02BB (ʻ) as well as ', ‘, ’
        val uzLatinInstall = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Ushbu ilovani o\u02BBrnatasizmi?",
            buttonTexts = listOf("Bekor qilish", "O\u02BBrnatish"),
            strict = true
        )
        assertTrue(uzLatinInstall.shouldBlock)

        val uzLatinUpdate = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Ilovani yangilaysizmi?",
            buttonTexts = listOf("Yo\u2019q", "Yangilash"),
            strict = true
        )
        assertTrue(uzLatinUpdate.shouldBlock)

        val uzLatinContinueInstall = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Ilovani o'rnatishni davom ettirish?",
            buttonTexts = listOf("Bekor qilish", "Davom etish"),
            strict = true
        )
        assertTrue(uzLatinContinueInstall.shouldBlock)

        val uzCyrillicInstall = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Ушбу иловани ўрнатасизми?",
            buttonTexts = listOf("Бекор қилиш", "Ўрнатиш"),
            strict = true
        )
        assertTrue(uzCyrillicInstall.shouldBlock)

        val uzCyrillicUpdate = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Иловани янгилайсизми?",
            buttonTexts = listOf("Йўқ", "Янгилаш"),
            strict = true
        )
        assertTrue(uzCyrillicUpdate.shouldBlock)

        // Uninstall must not be blocked
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Ushbu ilovani o\u02BBchirib tashlaysizmi?",
                buttonTexts = listOf("Bekor qilish", "O\u02BBchirish"),
                strict = true
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Иловани ўчириб ташлайсизми?",
                buttonTexts = listOf("Бекор қилиш", "Ўчириш"),
                strict = true
            ).shouldBlock
        )

        // Post-install completion & negative button must not be blocked
        assertFalse(
            InstallerScreenPolicy.assess(
                "Ilova o\u02BBrnatildi. Tayyor Ochish",
                strict = true
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assess(
                "Xavfsizlik tekshiruvi. O\u02BBrnatmaslik",
                strict = true
            ).shouldBlock
        )

        // Runtime permissions in Uzbek Latin and Cyrillic must not be blocked
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Ilova kameradan foydalanishiga ruxsat berasizmi?",
                buttonTexts = listOf("Ilovadan foydalanishda", "Faqat shu safar", "Ruxsat berilmasin"),
                strict = true
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Иловага рухсат берилсинми?",
                buttonTexts = listOf("Иловадан фойдаланганда", "Фақат шу сафар", "Рухсат бермаслик"),
                strict = true
            ).shouldBlock
        )

        // Play Protect warnings in Uzbek Latin and Cyrillic remain unobstructed when identified by trusted metadata
        val uzLatinPlayProtect = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Play Protect tomonidan bloklandi. Zararli ilova bloklandi.",
            buttonTexts = listOf("OK", "Baribir o\u02BBrnatish"),
            strict = true,
            windowPackage = "com.android.vending"
        )
        assertFalse(uzLatinPlayProtect.shouldBlock)
        assertTrue(uzLatinPlayProtect.playProtectWarning)

        val uzCyrillicPlayProtect = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Play Protect томонидан блокланди. Зарарли илова блокланди.",
            buttonTexts = listOf("OK", "Барибир ўрнатиш"),
            strict = true,
            windowPackage = "com.google.android.gms"
        )
        assertFalse(uzCyrillicPlayProtect.shouldBlock)
        assertTrue(uzCyrillicPlayProtect.playProtectWarning)
    }

    @Test
    fun russianInstallerScreensAreClassifiedAccurately() {
        assertTrue(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Установить это приложение?",
                buttonTexts = listOf("Отмена", "Установить"),
                strict = true
            ).shouldBlock
        )
        assertTrue(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Обновить приложение?",
                buttonTexts = listOf("Нет", "Обновить"),
                strict = true
            ).shouldBlock
        )
        assertTrue(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Продолжить установку?",
                buttonTexts = listOf("Отмена", "Продолжить"),
                strict = true
            ).shouldBlock
        )

        // Negative / uninstall / permission screens must not be blocked
        assertFalse(
            InstallerScreenPolicy.assess(
                "Установка отклонена. Не устанавливать",
                strict = true
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Удалить это приложение?",
                buttonTexts = listOf("Отмена", "Удалить"),
                strict = true
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Разрешить доступ?",
                buttonTexts = listOf("При использовании приложения", "Только этот раз", "Запретить"),
                strict = true
            ).shouldBlock
        )

        // Russian Play Protect warnings remain visible and unobstructed when identified by trusted metadata
        val ruPlayProtectYo = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Заблокировано Google Play Защитой. Вредоносное приложение заблокировано.",
            buttonTexts = listOf("Понятно", "Всё равно установить"),
            strict = true,
            activityClass = "com.google.android.finsky.protect.PlayProtectDialogActivity"
        )
        assertFalse(ruPlayProtectYo.shouldBlock)
        assertTrue(ruPlayProtectYo.playProtectWarning)

        val ruPlayProtectE = InstallerScreenPolicy.assessScreen(
            allVisibleText = "Отправить приложение на проверку?",
            buttonTexts = listOf("Не отправлять", "Все равно установить"),
            strict = true,
            buttonViewIds = listOf("com.android.vending:id/install_anyway_button")
        )
        assertFalse(ruPlayProtectE.shouldBlock)
        assertTrue(ruPlayProtectE.playProtectWarning)
    }

    @Test
    fun recognizesSystemInstallerControlViewIds() {
        assertTrue(InstallerScreenPolicy.isActionButtonViewId("com.android.packageinstaller:id/install_button"))
        assertTrue(InstallerScreenPolicy.isActionButtonViewId("android:id/button1"))
        assertTrue(InstallerScreenPolicy.isActionButtonViewId("com.miui.packageinstaller:id/btn_cancel"))
        assertTrue(InstallerScreenPolicy.isPlayProtectPackage("com.android.vending"))
        assertTrue(InstallerScreenPolicy.isPlayProtectPackage("com.google.android.gms"))
        assertTrue(InstallerScreenPolicy.isPlayProtectClass("com.google.android.finsky.protect.PlayProtectDialogActivity"))

        // Explicit install/cancel view IDs allow blocking even with OEM-specific button copy
        val byButtonIds = InstallerScreenPolicy.assessScreen(
            allVisibleText = "App setup",
            buttonTexts = listOf("Back", "Proceed"),
            strict = true,
            viewIds = listOf("com.android.packageinstaller:id/install_confirm_question"),
            buttonViewIds = listOf(
                "com.android.packageinstaller:id/cancel_button",
                "com.android.packageinstaller:id/install_button"
            )
        )
        assertTrue(byButtonIds.shouldBlock)

        // Continue button + install_confirm_question view ID triggers block
        val byConfirmIdAndContinue = InstallerScreenPolicy.assessScreen(
            allVisibleText = "App setup",
            buttonTexts = listOf("Cancel", "Continue"),
            strict = true,
            viewIds = listOf("com.google.android.packageinstaller:id/install_confirm_question"),
            buttonViewIds = listOf("android:id/button2", "android:id/button1")
        )
        assertTrue(byConfirmIdAndContinue.shouldBlock)

        // Uninstall & permission view IDs must suppress blocking
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Do you want to install or remove?",
                buttonTexts = listOf("Cancel", "Install"),
                strict = true,
                viewIds = listOf(
                    "com.android.packageinstaller:id/uninstall_confirm",
                    "com.android.packageinstaller:id/keep_data_checkbox"
                )
            ).shouldBlock
        )
        assertFalse(
            InstallerScreenPolicy.assessScreen(
                allVisibleText = "Install permission",
                buttonTexts = listOf("Cancel", "Install"),
                strict = true,
                buttonViewIds = listOf("com.android.permissioncontroller:id/permission_allow_button")
            ).shouldBlock
        )
    }
}
