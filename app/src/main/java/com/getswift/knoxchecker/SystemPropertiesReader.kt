package com.getswift.knoxchecker

import android.annotation.SuppressLint
import java.lang.reflect.Method

object SystemPropertiesReader {

    private val getMethod: Method? by lazy {
        try {
            @SuppressLint("PrivateApi")
            val clazz = Class.forName("android.os.SystemProperties")
            clazz.getMethod("get", String::class.java)
        } catch (_: Throwable) {
            null
        }
    }

    private val getWithDefaultMethod: Method? by lazy {
        try {
            @SuppressLint("PrivateApi")
            val clazz = Class.forName("android.os.SystemProperties")
            clazz.getMethod("get", String::class.java, String::class.java)
        } catch (_: Throwable) {
            null
        }
    }

    fun get(key: String, defaultValue: String = ""): String {
        return try {
            val method = getWithDefaultMethod
            if (method != null) {
                (method.invoke(null, key, defaultValue) as? String)?.trim().orEmpty()
            } else {
                val fallback = getMethod?.invoke(null, key) as? String
                fallback?.trim()?.ifEmpty { defaultValue } ?: defaultValue
            }
        } catch (_: Throwable) {
            defaultValue
        }
    }

    fun getOrNull(key: String): String? {
        val value = get(key)
        return value.ifBlank { null }
    }

    fun firstNonEmpty(vararg keys: String): String? {
        for (key in keys) {
            val value = getOrNull(key)
            if (value != null) return value
        }
        return null
    }
}
