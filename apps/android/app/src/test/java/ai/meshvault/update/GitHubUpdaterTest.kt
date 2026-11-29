package ai.meshvault.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GitHubUpdaterTest {

    @Test
    fun parsesReleaseAndDetectsNewerCommit() {
        val json = """
            {
              "tag_name": "preview-latest",
              "target_commitish": "23a544f472304b9867729618adc81362d381d0d8",
              "html_url": "https://github.com/Knox1986X/MeshVault/releases/tag/preview-latest",
              "body": "Latest CI build",
              "assets": [
                {
                  "name": "MeshVault-android-release-preview.apk",
                  "browser_download_url": "https://example.invalid/release.apk",
                  "size": 34758755,
                  "updated_at": "2026-11-29T09:11:50Z"
                },
                {
                  "name": "SHA256SUMS-android.txt",
                  "browser_download_url": "https://example.invalid/sums.txt",
                  "size": 198,
                  "updated_at": "2026-11-29T09:11:48Z"
                }
              ]
            }
        """.trimIndent()

        val newer = GitHubUpdater.parseReleaseJson(
            json = json,
            isDebugBuild = false,
            currentVersion = "0.2.0",
            currentCommitSha = "608a4d50",
            currentBuildEpochMs = 1764400000000L
        )
        assertEquals("23a544f4", newer.targetCommitSha)
        assertNotNull(newer.apkAsset)
        assertEquals("MeshVault-android-release-preview.apk", newer.apkAsset?.name)
        assertTrue(newer.updateAvailable)

        val same = GitHubUpdater.parseReleaseJson(
            json = json,
            isDebugBuild = false,
            currentVersion = "0.3.0",
            currentCommitSha = "23a544f4",
            currentBuildEpochMs = 1764407510000L
        )
        assertFalse(same.updateAvailable)
    }

    @Test
    fun parsesSha256SumsCleanly() {
        val sums = """
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  MeshVault-android-debug.apk
            fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  MeshVault-android-release-preview.apk
        """.trimIndent()
        assertEquals(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            GitHubUpdater.parseSha256ForAsset(sums, "MeshVault-android-release-preview.apk")
        )
    }
}
