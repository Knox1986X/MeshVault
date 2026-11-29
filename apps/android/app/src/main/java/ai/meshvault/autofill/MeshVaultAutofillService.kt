package ai.meshvault.autofill

import android.app.assist.AssistStructure
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.CancellationSignal
import android.os.PersistableBundle
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.v1.InlineSuggestionUi
import ai.meshvault.data.VaultRepository

/**
 * Enhanced Android AutofillService:
 * - Anti-phishing eTLD+1 validation + HTTP downgrade / Punycode warnings
 * - Android 11+ Inline Keyboard Suggestions (`InlinePresentation`)
 * - Automatic 2FA TOTP copy into sensitive clipboard when filling a login
 */
class MeshVaultAutofillService : AutofillService() {

    private data class ParsedFields(
        var usernameId: AutofillId? = null,
        var passwordId: AutofillId? = null,
        var webDomain: String? = null,
        var webScheme: String? = null,
        var packageName: String? = null
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val handle = VaultRepository.currentHandle()
        if (handle == null || !handle.isUnlocked()) {
            callback.onSuccess(null)
            return
        }

        val structure = request.fillContexts.lastOrNull()?.structure ?: run {
            callback.onSuccess(null)
            return
        }

        val parsed = ParsedFields(packageName = structure.activityComponent?.packageName)
        for (i in 0 until structure.windowNodeCount) {
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, parsed)
        }

        val userId = parsed.usernameId
        val passId = parsed.passwordId
        if (userId == null && passId == null) {
            callback.onSuccess(null)
            return
        }

        val targetIsHttp = parsed.webScheme.equals("http", ignoreCase = true)
        val allSecrets = handle.listSecrets()
        val matched = allSecrets.mapNotNull { item ->
            val targetDomain = parsed.webDomain
            if (targetDomain != null) {
                val res = DomainMatcher.evaluate(item.primaryUri, targetDomain, targetIsHttp)
                if (res.matches) item to res else null
            } else {
                val pkg = parsed.packageName?.lowercase().orEmpty()
                if (pkg.isNotEmpty() &&
                    (item.primaryUri?.lowercase()?.contains(pkg) == true ||
                        item.title.lowercase().contains(pkg.substringAfterLast('.')))
                ) {
                    item to DomainMatchResult(
                        matches = true,
                        exactHost = false,
                        insecureHttpDowngrade = false,
                        suspiciousPunycode = false
                    )
                } else {
                    null
                }
            }
        }

        if (matched.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest?.inlinePresentationSpecs
        } else {
            null
        }

        val responseBuilder = FillResponse.Builder()
        matched.take(8).forEachIndexed { idx, (entry, match) ->
            val subtitle = buildString {
                append(entry.username)
                if (match.insecureHttpDowngrade) append(" • ⚠ HTTP DOWNGRADE")
                if (match.suspiciousPunycode) append(" • ⚠ PUNYCODE")
                if (entry.hasTotp) append(" • 2FA")
            }

            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_2).apply {
                setTextViewText(android.R.id.text1, entry.title)
                setTextViewText(android.R.id.text2, subtitle)
            }

            val datasetBuilder = Dataset.Builder(presentation)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !inlineSpecs.isNullOrEmpty()) {
                val spec = inlineSpecs[idx.coerceAtMost(inlineSpecs.lastIndex)]
                buildInlinePresentation(entry.title, entry.username, spec)?.let { inlinePres ->
                    datasetBuilder.setInlinePresentation(inlinePres)
                }
            }

            if (userId != null) {
                datasetBuilder.setValue(userId, AutofillValue.forText(entry.username))
            }
            if (passId != null) {
                datasetBuilder.setValue(passId, AutofillValue.forText(entry.password))
            }
            responseBuilder.addDataset(datasetBuilder.build())

            // Convenience: copy first matched entry's live 2FA TOTP to sensitive clipboard if present
            if (idx == 0 && entry.hasTotp && !match.insecureHttpDowngrade) {
                val now = (System.currentTimeMillis() / 1000).toULong()
                runCatching { handle.computeTotp(entry.id, now) }.getOrNull()?.let { totp ->
                    copySensitiveTotp(totp.code)
                }
            }
        }

        val saveTargets = listOfNotNull(userId, passId).toTypedArray()
        if (saveTargets.isNotEmpty()) {
            responseBuilder.setSaveInfo(
                SaveInfo.Builder(
                    SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME,
                    saveTargets
                ).build()
            )
        }

        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val handle = VaultRepository.currentHandle()
        if (handle == null || !handle.isUnlocked()) {
            callback.onFailure("Unlock MeshVault to save credentials")
            return
        }
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }
        val parsed = ParsedFields(packageName = structure.activityComponent?.packageName)
        var capturedUser = ""
        var capturedPass = ""

        fun collect(node: AssistStructure.ViewNode) {
            val hints = node.autofillHints.orEmpty()
            val text = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
            if (text != null) {
                if (hints.any { it.contains(View.AUTOFILL_HINT_PASSWORD, ignoreCase = true) }) {
                    capturedPass = text
                } else if (hints.any { it.contains(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) }) {
                    capturedUser = text
                }
            }
            for (i in 0 until node.childCount) collect(node.getChildAt(i))
        }

        for (i in 0 until structure.windowNodeCount) {
            traverseNode(structure.getWindowNodeAt(i).rootViewNode, parsed)
            collect(structure.getWindowNodeAt(i).rootViewNode)
        }

        if (capturedPass.isNotEmpty()) {
            val title = parsed.webDomain ?: parsed.packageName ?: "Saved Login"
            handle.upsertLogin(
                id = null,
                title = title,
                username = capturedUser,
                password = capturedPass,
                uri = parsed.webDomain?.let { "${parsed.webScheme ?: "https"}://$it" },
                totpSecret = null,
                notes = "Saved via Android Autofill"
            )
        }
        callback.onSuccess()
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun buildInlinePresentation(
        title: String,
        subtitle: String,
        spec: android.widget.inline.InlinePresentationSpec
    ): InlinePresentation? {
        return runCatching {
            val slice = InlineSuggestionUi.newContentBuilder(
                android.app.PendingIntent.getActivity(
                    this,
                    0,
                    android.content.Intent(),
                    android.app.PendingIntent.FLAG_IMMUTABLE
                )
            )
                .setTitle(title)
                .setSubtitle(subtitle)
                .build()
                .slice
            InlinePresentation(slice, spec, false)
        }.getOrNull()
    }

    private fun copySensitiveTotp(code: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("MeshVault 2FA", code).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean("android.content.extra.IS_SENSITIVE", true)
                }
            }
        }
        cm.setPrimaryClip(clip)
    }

    private fun traverseNode(node: AssistStructure.ViewNode, out: ParsedFields) {
        if (out.webDomain == null && !node.webDomain.isNullOrBlank()) {
            out.webDomain = node.webDomain
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && out.webScheme == null) {
            out.webScheme = node.webScheme
        }
        val hints = node.autofillHints.orEmpty()
        val id = node.autofillId
        if (id != null) {
            if (hints.any { it.contains(View.AUTOFILL_HINT_PASSWORD, ignoreCase = true) } ||
                node.inputType and android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD != 0
            ) {
                out.passwordId = id
            } else if (hints.any {
                    it.contains(View.AUTOFILL_HINT_USERNAME, ignoreCase = true) ||
                        it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS, ignoreCase = true)
                }
            ) {
                out.usernameId = id
            }
        }
        for (i in 0 until node.childCount) {
            traverseNode(node.getChildAt(i), out)
        }
    }
}
