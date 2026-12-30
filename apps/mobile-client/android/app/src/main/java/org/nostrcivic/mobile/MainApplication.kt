package org.nostrcivic.mobile

import android.app.Application

/**
 * Pure Kotlin application entrypoint for SiON Horizon & SiON Node.
 * Calls Rust UniFFI (`libcivic_ffi_core.so`) directly via JNA — zero React Native/JS runtime.
 */
class MainApplication : Application()
