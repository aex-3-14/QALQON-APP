package uz.qalqon.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class HiddenDownloadFolderScanTest {

    @Test
    fun scansDotPrefixedDownloadSubdirsUpToDepthCapWhileSkippingTrashAndThumbnails() {
        val root = Files.createTempDirectory("qalqon_hidden_scan").toFile()
        try {
            val download = File(root, "Download").apply { mkdirs() }
            val hidden1 = File(download, ".hidden_downloads").apply { mkdirs() }
            val hidden2 = File(hidden1, "sub2").apply { mkdirs() }
            val hidden3 = File(hidden2, "sub3").apply { mkdirs() }
            val hidden4 = File(hidden3, ".sub4").apply { mkdirs() }
            val hidden5 = File(hidden4, "too_deep").apply { mkdirs() }

            val apk1 = File(hidden1, "first.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val apks1 = File(hidden1, "bundle.apks").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val xapk2 = File(hidden2, "game.xapk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val apkm3 = File(hidden3, "mirror.apkm").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val rar3 = File(hidden3, "packed.rar").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val sevenZ3 = File(hidden3, "packed.7z").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val apk4 = File(hidden4, "depth4.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }
            val apk5 = File(hidden5, "depth5.apk").apply { writeBytes(byteArrayOf(1, 2, 3)) }

            // Non-APK/archive files in hidden dirs must be excluded by extension filter.
            File(hidden1, ".nomedia").writeBytes(byteArrayOf(0))
            File(hidden1, "readme.txt").writeText("hello")
            File(hidden1, "photo.jpg").writeBytes(byteArrayOf(1, 2))
            File(hidden1, "archive.zip").writeBytes(byteArrayOf(1, 2))

            // .thumbnails, .Trash, .Trash-1000, and top-level Android must be skipped.
            val thumbs = File(download, ".thumbnails").apply { mkdirs() }
            File(thumbs, "ignored_thumb.apk").writeBytes(byteArrayOf(1))
            val trash = File(download, ".Trash").apply { mkdirs() }
            File(trash, "ignored_trash.apk").writeBytes(byteArrayOf(1))
            val trashUid = File(download, ".Trash-1000").apply { mkdirs() }
            File(trashUid, "ignored_trash_uid.apk").writeBytes(byteArrayOf(1))
            val androidPrivate = File(root, "Android/data/com.other").apply { mkdirs() }
            File(androidPrivate, "ignored_android.apk").writeBytes(byteArrayOf(1))

            val found = StorageApkCursor.collectScannableFiles(root).map { it.canonicalPath }.toSet()

            assertTrue(apk1.canonicalPath in found)
            assertTrue(apks1.canonicalPath in found)
            assertTrue(xapk2.canonicalPath in found)
            assertTrue(apkm3.canonicalPath in found)
            assertTrue(rar3.canonicalPath in found)
            assertTrue(sevenZ3.canonicalPath in found)
            assertTrue(apk4.canonicalPath in found)

            assertFalse("Hidden depth beyond cap (${StorageApkCursor.MAX_HIDDEN_DEPTH}) must be skipped", apk5.canonicalPath in found)
            assertEquals(7, found.size)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun directoryAndExtensionFiltersMatchExpectedRules() {
        assertTrue(StorageApkCursor.shouldSkipDirectory(".thumbnails", depth = 1, hiddenDepth = 0))
        assertTrue(StorageApkCursor.shouldSkipDirectory(".Trash", depth = 1, hiddenDepth = 0))
        assertTrue(StorageApkCursor.shouldSkipDirectory(".Trash-1000", depth = 1, hiddenDepth = 0))
        assertTrue(StorageApkCursor.shouldSkipDirectory("Android", depth = 0, hiddenDepth = 0))
        assertFalse(StorageApkCursor.shouldSkipDirectory("Android", depth = 1, hiddenDepth = 0))
        assertFalse(StorageApkCursor.shouldSkipDirectory(".telegram", depth = 1, hiddenDepth = 0))
        assertTrue(StorageApkCursor.shouldSkipDirectory("sub", depth = 5, hiddenDepth = StorageApkCursor.MAX_HIDDEN_DEPTH))

        assertTrue(StorageApkCursor.isEligibleFileName("app.APK"))
        assertTrue(StorageApkCursor.isEligibleFileName("app.apks"))
        assertTrue(StorageApkCursor.isEligibleFileName("app.xapk"))
        assertTrue(StorageApkCursor.isEligibleFileName("app.apkm"))
        assertTrue(StorageApkCursor.isEligibleFileName("app.rar"))
        assertTrue(StorageApkCursor.isEligibleFileName("app.7z"))
        assertFalse(StorageApkCursor.isEligibleFileName(".nomedia"))
        assertFalse(StorageApkCursor.isEligibleFileName("document.pdf"))
        assertFalse(StorageApkCursor.isEligibleFileName("bundle.zip"))
    }
}
