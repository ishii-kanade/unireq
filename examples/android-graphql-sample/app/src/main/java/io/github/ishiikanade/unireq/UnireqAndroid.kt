package io.github.ishiikanade.unireq

import android.content.Context
import java.util.concurrent.atomic.AtomicBoolean

object UnireqAndroid {
    private val initialized = AtomicBoolean(false)

    init {
        System.loadLibrary("unireq")
    }

    @JvmStatic
    private external fun nativeInit(context: Context): Boolean

    @JvmStatic
    fun init(context: Context): Boolean {
        if (initialized.get()) {
            return true
        }
        val appContext = context.applicationContext ?: context
        val ok = nativeInit(appContext)
        if (ok) {
            initialized.set(true)
        }
        return ok
    }
}
