package com.xtremission.mailmaster

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import androidx.core.content.FileProvider
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    private val securityChannel = "com.xtremission.mailmaster/security"
    private val oauthEventsChannel = "com.xtremission.mailmaster/oauth_callbacks"
    private val keystoreAlias = "com.xtremission.mailmaster.wrapping_key_v1"
    private val prefsName = "mailmaster_hw_vault"
    private val prefWrappedKey = "wrapped_master_key_v1"

    private var oauthEventSink: EventChannel.EventSink? = null
    private var pendingCallbackUri: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Harden recents preview & screenshots by default for email security.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        handleOAuthIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleOAuthIntent(intent)
    }

    private fun handleOAuthIntent(intent: Intent?) {
        val data = intent?.data ?: return
        val scheme = data.scheme ?: return
        if (scheme == "com.xtremission.mailmaster" || scheme.startsWith("com.googleusercontent.apps.")) {
            val uriStr = data.toString()
            val sink = oauthEventSink
            if (sink != null) {
                sink.success(uriStr)
            } else {
                pendingCallbackUri = uriStr
            }
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, securityChannel)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "setScreenSecurity" -> {
                        val enabled = call.argument<Boolean>("enabled") ?: true
                        if (enabled) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                        result.success(enabled)
                    }
                    "getOrCreateHardwareKeyHex" -> {
                        try {
                            result.success(getOrCreateHardwareWrappedKeyHex())
                        } catch (e: Exception) {
                            result.error("KEYSTORE_ERROR", e.message, null)
                        }
                    }
                    "openLocalFile" -> {
                        val path = call.argument<String>("path")
                        val mimeType = call.argument<String>("mimeType") ?: "*/*"
                        if (path.isNullOrBlank()) {
                            result.error("INVALID_ARGS", "Missing file path", null)
                        } else {
                            try {
                                val file = File(path)
                                if (!file.exists()) {
                                    result.error("NOT_FOUND", "File does not exist: $path", null)
                                } else {
                                    val uri = FileProvider.getUriForFile(
                                        this,
                                        "${applicationContext.packageName}.fileprovider",
                                        file
                                    )
                                    val viewIntent = Intent(Intent.ACTION_VIEW).apply {
                                        setDataAndType(uri, mimeType)
                                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                    }
                                    val chooser = Intent.createChooser(viewIntent, "Open ${file.name}")
                                    startActivity(chooser)
                                    result.success(true)
                                }
                            } catch (e: Exception) {
                                result.error("OPEN_FILE_ERROR", e.message ?: "Failed to open file", null)
                            }
                        }
                    }
                    else -> result.notImplemented()
                }
            }

        EventChannel(flutterEngine.dartExecutor.binaryMessenger, oauthEventsChannel)
            .setStreamHandler(object : EventChannel.StreamHandler {
                override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
                    oauthEventSink = events
                    pendingCallbackUri?.let {
                        events?.success(it)
                        pendingCallbackUri = null
                    }
                }

                override fun onCancel(arguments: Any?) {
                    oauthEventSink = null
                }
            })
    }

    private fun getOrCreateWrappingKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(keystoreAlias, null) as? SecretKey)?.let { return it }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            keystoreAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    private fun getOrCreateHardwareWrappedKeyHex(): String {
        val prefs = getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val wrappingKey = getOrCreateWrappingKey()
        val stored = prefs.getString(prefWrappedKey, null)

        val rawMasterBytes: ByteArray = if (stored != null && stored.contains(":")) {
            val parts = stored.split(":", limit = 2)
            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val ct = Base64.decode(parts[1], Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        } else {
            val fresh = ByteArray(32)
            SecureRandom().nextBytes(fresh)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, wrappingKey)
            val ct = cipher.doFinal(fresh)
            val encoded = Base64.encodeToString(cipher.iv, Base64.NO_WRAP) +
                ":" + Base64.encodeToString(ct, Base64.NO_WRAP)
            prefs.edit().putString(prefWrappedKey, encoded).apply()
            fresh
        }

        return rawMasterBytes.joinToString("") { "%02x".format(it) }
    }
}
